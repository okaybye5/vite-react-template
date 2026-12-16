import { Hono } from "hono";
import type { Context, MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";

// ---------------------------------------------------------------------------
// 타입 정의 (D1 중 필요한 부분만 직접 정의: 빌드 오류 방지용)
// ---------------------------------------------------------------------------
type Statement = {
	bind: (...values: unknown[]) => Statement;
	first: <T = Record<string, unknown>>() => Promise<T | null>;
	all: <T = Record<string, unknown>>() => Promise<{ results: T[] }>;
	run: () => Promise<unknown>;
};
type Database = {
	prepare: (query: string) => Statement;
	batch: (statements: Statement[]) => Promise<unknown[]>;
};
type Bindings = {
	DB: Database;
	PEPPER?: string;
	SESSION_SECRET?: string;
};
type SessionUser = {
	id: number;
	emp_no: string;
	name: string;
	dept_id: number | null;
	role: string;
	status: string;
};
type Variables = { user: SessionUser };
type AppEnv = { Bindings: Bindings; Variables: Variables };

// ---------------------------------------------------------------------------
// 상수
// ---------------------------------------------------------------------------
const COOKIE_NAME = "mk_session";
const IDLE_SECONDS = 30 * 60; // 30분 미사용 시 자동 로그아웃
const MAX_SESSION_SECONDS = 12 * 60 * 60; // 로그인 후 최대 12시간
const MAX_FAILS = 5; // 비밀번호 5회 오류 시 잠금
const LOCK_MINUTES = 15;
const MAX_CHUNK = 30; // 한 번에 처리할 최대 건수 (무료 플랜의 요청당 DB 호출 제한 대비)
const EMP_RE = /^[A-Z0-9]{4,20}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const MAX_IMAGES = 3; // 글당 사진 수
const MAX_IMAGE_B64 = 280000; // 사진 1장(약 200KB)을 글자로 바꾼 최대 길이
const MAX_THUMB_B64 = 60000; // 축소본(약 40KB)
const MAX_POSTS_PER_DAY = 30;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const CATEGORIES: Record<string, string[]> = {
	supply: ["가구", "가전", "사무용품", "전산·IT", "공구·자재", "생활용품", "기타"],
	trade: ["가전", "가구", "생활용품", "도서", "의류·잡화", "레저·취미", "기타"],
};
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 0·O·1·I 제외

// ---------------------------------------------------------------------------
// 암호 관련 도구
// ---------------------------------------------------------------------------
const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

function fromHex(hex: string) {
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++) {
		out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	}
	return out;
}

async function hmacKey(secret: string) {
	return crypto.subtle.importKey(
		"raw",
		encoder.encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign", "verify"],
	);
}

async function hmacHex(secret: string, message: string): Promise<string> {
	const key = await hmacKey(secret);
	const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
	return toHex(new Uint8Array(sig));
}

// 서명 비교는 시간차 공격을 막기 위해 verify 함수로 처리
async function hmacVerifyHex(
	secret: string,
	message: string,
	hex: string,
): Promise<boolean> {
	if (!/^[0-9a-f]{64}$/.test(hex)) return false;
	const key = await hmacKey(secret);
	return crypto.subtle.verify(
		"HMAC",
		key,
		fromHex(hex),
		encoder.encode(message),
	);
}

function randomHex(byteLength: number): string {
	return toHex(crypto.getRandomValues(new Uint8Array(byteLength)));
}

// ---------------------------------------------------------------------------
// 입력 검사 도구
// ---------------------------------------------------------------------------
function text(value: unknown): string {
	return typeof value === "string" ? value.trim() : "";
}

function compact(value: string): string {
	return value.replace(/\s+/g, "");
}

async function readJson(c: Context<AppEnv>): Promise<Record<string, unknown>> {
	try {
		const body: unknown = await c.req.json();
		if (typeof body === "object" && body !== null) {
			return body as Record<string, unknown>;
		}
	} catch {
		// 잘못된 요청 본문은 빈 값으로 처리
	}
	return {};
}

function toInt(value: unknown): number | null {
	const n =
		typeof value === "number"
			? value
			: typeof value === "string" && value.trim() !== ""
				? Number(value)
				: Number.NaN;
	return Number.isInteger(n) ? n : null;
}

function makeInviteCode(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(8));
	return Array.from(bytes)
		.map((b) => CODE_ALPHABET.charAt(b % 32))
		.join("");
}

// 글자(base64)로 저장된 사진을 원래 데이터로 되돌림
function decodeBase64(b64: string): ArrayBuffer {
	const native = (Uint8Array as unknown as { fromBase64?: (s: string) => Uint8Array })
		.fromBase64;
	if (typeof native === "function") {
		return native.call(Uint8Array, b64).buffer as ArrayBuffer;
	}
	const bin = atob(b64);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out.buffer;
}

function nowSeconds(): number {
	return Math.floor(Date.now() / 1000);
}

// ---------------------------------------------------------------------------
// 세션 (서명된 쿠키, 요청할 때마다 30분 연장)
// 쿠키 형식: 회원번호.로그인시각.만료시각.서명
// ---------------------------------------------------------------------------
async function issueSession(
	c: Context<AppEnv>,
	userId: number,
	issuedAt: number,
): Promise<void> {
	const secret = c.env.SESSION_SECRET;
	if (!secret) return;
	const exp = nowSeconds() + IDLE_SECONDS;
	const payload = `${userId}.${issuedAt}.${exp}`;
	const sig = await hmacHex(secret, payload);
	setCookie(c, COOKIE_NAME, `${payload}.${sig}`, {
		httpOnly: true,
		secure: true,
		sameSite: "Strict",
		path: "/",
		maxAge: IDLE_SECONDS,
	});
}

async function authenticate(
	c: Context<AppEnv>,
): Promise<{ user: SessionUser; issuedAt: number } | null> {
	const secret = c.env.SESSION_SECRET;
	if (!secret) return null;
	const token = getCookie(c, COOKIE_NAME);
	if (!token) return null;
	const parts = token.split(".");
	if (parts.length !== 4) return null;
	const uid = Number(parts[0] ?? "");
	const iat = Number(parts[1] ?? "");
	const exp = Number(parts[2] ?? "");
	const sig = parts[3] ?? "";
	if (!Number.isInteger(uid) || !Number.isInteger(iat) || !Number.isInteger(exp)) {
		return null;
	}
	const now = nowSeconds();
	if (exp < now || now - iat > MAX_SESSION_SECONDS) return null;
	const valid = await hmacVerifyHex(secret, `${uid}.${iat}.${exp}`, sig);
	if (!valid) return null;
	// 매 요청마다 DB에서 현재 상태를 확인 (정지·권한 변경 즉시 반영)
	const user = await c.env.DB.prepare(
		"SELECT id, emp_no, name, dept_id, role, status FROM users WHERE id = ?",
	)
		.bind(uid)
		.first<SessionUser>();
	if (!user || user.status !== "approved") return null;
	return { user, issuedAt: iat };
}

// 로그인이 필요한 API에 사용 (이후 단계에서 계속 사용)
const requireAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
	const session = await authenticate(c);
	if (!session) {
		return c.json({ ok: false, message: "로그인이 필요합니다." }, 401);
	}
	c.set("user", session.user);
	await issueSession(c, session.user.id, session.issuedAt);
	await next();
};

function auditStmt(
	c: Context<AppEnv>,
	actorId: number | null,
	action: string,
	target: string,
	detail: string,
): Statement {
	return c.env.DB.prepare(
		"INSERT INTO audit_log (actor_id, action, target, detail) VALUES (?, ?, ?, ?)",
	).bind(actorId, action, target, detail);
}

// ---------------------------------------------------------------------------
// 앱 본체
// ---------------------------------------------------------------------------
const app = new Hono<AppEnv>();

app.onError((_err, c) => {
	return c.json({ ok: false, message: "서버 오류가 발생했습니다." }, 500);
});

// 모든 API: 응답 저장 금지, 변경 요청은 같은 사이트에서 온 것만 허용
app.use("/api/*", async (c, next) => {
	if (c.req.method !== "GET" && c.req.method !== "HEAD") {
		let sameSite = false;
		try {
			const origin = c.req.header("Origin");
			sameSite = !!origin && new URL(origin).host === new URL(c.req.url).host;
		} catch {
			sameSite = false;
		}
		if (!sameSite) {
			return c.json({ ok: false, message: "허용되지 않은 요청입니다." }, 403);
		}
	}
	await next();
	const path = new URL(c.req.url).pathname;
	if (!path.startsWith("/api/img/") && !path.startsWith("/api/thumb/")) {
		c.header("Cache-Control", "no-store");
	}
});

// 템플릿 동작 확인용 (유지)
app.get("/api/", (c) => c.json({ name: "Cloudflare" }));

// 상태 확인: DB 표 개수, 비밀값 설정 여부(값은 표시하지 않음)
app.get("/api/health", async (c) => {
	try {
		const result = await c.env.DB.prepare(
			"SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
		).first<{ n: number }>();
		return c.json({
			ok: true,
			tables: result ? result.n : 0,
			secrets: Boolean(c.env.PEPPER && c.env.SESSION_SECRET),
		});
	} catch {
		return c.json({ ok: false, message: "DB 연결 실패" }, 500);
	}
});

// 가입 화면의 소속 선택 목록
app.get("/api/departments", async (c) => {
	const rows = await c.env.DB.prepare(
		"SELECT id, name FROM departments ORDER BY sort_order, name",
	).all<{ id: number; name: string }>();
	return c.json({ ok: true, departments: rows.results });
});

// 가입 신청
app.post("/api/auth/signup", async (c) => {
	const pepper = c.env.PEPPER;
	if (!pepper) {
		return c.json({ ok: false, message: "서버 설정이 완료되지 않았습니다." }, 500);
	}
	const body = await readJson(c);
	const empNo = text(body.empNo).toUpperCase();
	const name = text(body.name);
	const deptId = Number(body.deptId);
	const pwHash = text(body.pwHash);
	const inviteCode = text(body.inviteCode)
		.toUpperCase()
		.replace(/[^A-Z0-9]/g, "");

	if (!/^[A-Z0-9]{4,20}$/.test(empNo)) {
		return c.json({ ok: false, message: "사번 형식이 올바르지 않습니다." }, 400);
	}
	if (name.length < 2 || name.length > 20) {
		return c.json({ ok: false, message: "이름을 2~20자로 입력해 주세요." }, 400);
	}
	if (!/^[0-9a-f]{64}$/.test(pwHash)) {
		return c.json({ ok: false, message: "비밀번호 처리 오류입니다." }, 400);
	}
	if (!Number.isInteger(deptId)) {
		return c.json({ ok: false, message: "소속을 선택해 주세요." }, 400);
	}

	const dept = await c.env.DB.prepare("SELECT id FROM departments WHERE id = ?")
		.bind(deptId)
		.first<{ id: number }>();
	if (!dept) {
		return c.json({ ok: false, message: "소속을 선택해 주세요." }, 400);
	}

	const existing = await c.env.DB.prepare(
		"SELECT id FROM users WHERE emp_no = ?",
	)
		.bind(empNo)
		.first<{ id: number }>();
	if (existing) {
		return c.json(
			{
				ok: false,
				message: "이미 가입 신청된 사번입니다. 로그인하거나 관리자에게 문의해 주세요.",
			},
			409,
		);
	}

	// 명부 일치 여부 (사번 + 이름)
	const roster = await c.env.DB.prepare(
		"SELECT name, dept_id FROM roster WHERE emp_no = ?",
	)
		.bind(empNo)
		.first<{ name: string; dept_id: number | null }>();
	const rosterMatch = !!roster && compact(roster.name) === compact(name);

	// 초대코드 일치 여부 (명부가 일치할 때만 확인)
	let inviteId: number | null = null;
	if (rosterMatch && inviteCode.length >= 6) {
		const codeHash = await hmacHex(pepper, `invite:${empNo}:${inviteCode}`);
		const invite = await c.env.DB.prepare(
			"SELECT id FROM invite_codes WHERE emp_no = ? AND code_hash = ? AND used_at IS NULL AND expires_at > datetime('now')",
		)
			.bind(empNo, codeHash)
			.first<{ id: number }>();
		if (invite) inviteId = invite.id;
	}

	const approved = rosterMatch && inviteId !== null;
	const salt = randomHex(16);
	const stored = await hmacHex(pepper, `${salt}:${pwHash}`);
	const finalName = roster && rosterMatch ? roster.name : name;
	const finalDept = roster && rosterMatch && roster.dept_id ? roster.dept_id : deptId;
	const status = approved ? "approved" : "pending";

	const statements: Statement[] = [
		c.env.DB.prepare(
			"INSERT INTO users (emp_no, name, dept_id, pw_hash, pw_salt, role, status) VALUES (?, ?, ?, ?, ?, 'user', ?)",
		).bind(empNo, finalName, finalDept, stored, salt, status),
	];
	if (inviteId !== null) {
		statements.push(
			c.env.DB.prepare(
				"UPDATE invite_codes SET used_at = datetime('now') WHERE id = ?",
			).bind(inviteId),
		);
	}
	statements.push(
		c.env.DB.prepare(
			"INSERT INTO audit_log (actor_id, action, target, detail) VALUES (NULL, 'signup', ?, ?)",
		).bind(empNo, status),
	);

	try {
		await c.env.DB.batch(statements);
	} catch (e) {
		const msg = e instanceof Error ? e.message : "";
		if (msg.includes("UNIQUE")) {
			return c.json({ ok: false, message: "이미 가입 신청된 사번입니다." }, 409);
		}
		throw e;
	}
	return c.json({ ok: true, status });
});

// 로그인
app.post("/api/auth/login", async (c) => {
	const pepper = c.env.PEPPER;
	if (!pepper || !c.env.SESSION_SECRET) {
		return c.json({ ok: false, message: "서버 설정이 완료되지 않았습니다." }, 500);
	}
	const body = await readJson(c);
	const empNo = text(body.empNo).toUpperCase();
	const pwHash = text(body.pwHash);
	const generic = { ok: false, message: "사번 또는 비밀번호가 일치하지 않습니다." };

	if (!/^[A-Z0-9]{4,20}$/.test(empNo) || !/^[0-9a-f]{64}$/.test(pwHash)) {
		return c.json(generic, 401);
	}

	const row = await c.env.DB.prepare(
		"SELECT id, status, pw_hash, pw_salt, (locked_until IS NOT NULL AND locked_until > datetime('now')) AS locked FROM users WHERE emp_no = ?",
	)
		.bind(empNo)
		.first<{
			id: number;
			status: string;
			pw_hash: string;
			pw_salt: string;
			locked: number;
		}>();

	if (!row) {
		// 없는 사번도 같은 시간이 걸리도록 계산만 수행
		await hmacHex(pepper, `dummy:${pwHash}`);
		return c.json(generic, 401);
	}
	if (row.locked) {
		return c.json(
			{
				ok: false,
				message: `로그인 시도가 너무 많습니다. ${LOCK_MINUTES}분 후 다시 시도해 주세요.`,
			},
			429,
		);
	}

	const passOk = await hmacVerifyHex(pepper, `${row.pw_salt}:${pwHash}`, row.pw_hash);
	if (!passOk) {
		await c.env.DB.prepare(
			`UPDATE users SET fail_count = CASE WHEN fail_count + 1 >= ${MAX_FAILS} THEN 0 ELSE fail_count + 1 END, locked_until = CASE WHEN fail_count + 1 >= ${MAX_FAILS} THEN datetime('now', '+${LOCK_MINUTES} minutes') ELSE locked_until END WHERE id = ?`,
		)
			.bind(row.id)
			.run();
		return c.json(generic, 401);
	}

	if (row.status === "pending") {
		return c.json(
			{ ok: false, code: "pending", message: "관리자 승인 대기 중입니다. 승인 후 이용할 수 있습니다." },
			403,
		);
	}
	if (row.status !== "approved") {
		return c.json(
			{ ok: false, code: "suspended", message: "이용이 제한된 계정입니다. 관리자에게 문의해 주세요." },
			403,
		);
	}

	await c.env.DB.prepare(
		"UPDATE users SET fail_count = 0, locked_until = NULL, last_login_at = datetime('now') WHERE id = ?",
	)
		.bind(row.id)
		.run();
	await issueSession(c, row.id, nowSeconds());
	return c.json({ ok: true });
});

// 로그아웃
app.post("/api/auth/logout", (c) => {
	deleteCookie(c, COOKIE_NAME, { path: "/", secure: true });
	return c.json({ ok: true });
});

// 내 정보 (화면이 로그인 상태를 확인할 때 사용)
app.get("/api/me", requireAuth, async (c) => {
	const user = c.get("user");
	const dept = await c.env.DB.prepare(
		"SELECT name FROM departments WHERE id = ?",
	)
		.bind(user.dept_id)
		.first<{ name: string }>();
	return c.json({
		ok: true,
		user: {
			id: user.id,
			empNo: user.emp_no,
			name: user.name,
			role: user.role,
			dept: dept ? dept.name : null,
		},
	});
});

// ---------------------------------------------------------------------------
// 비밀번호 변경 (본인)
// ---------------------------------------------------------------------------
app.post("/api/auth/change-password", requireAuth, async (c) => {
	const pepper = c.env.PEPPER;
	if (!pepper) {
		return c.json({ ok: false, message: "서버 설정이 완료되지 않았습니다." }, 500);
	}
	const user = c.get("user");
	const body = await readJson(c);
	const oldHash = text(body.oldHash);
	const newHash = text(body.newHash);
	if (!HASH_RE.test(oldHash) || !HASH_RE.test(newHash)) {
		return c.json({ ok: false, message: "비밀번호 처리 오류입니다." }, 400);
	}
	if (oldHash === newHash) {
		return c.json({ ok: false, message: "현재와 다른 비밀번호를 입력해 주세요." }, 400);
	}
	const row = await c.env.DB.prepare(
		"SELECT pw_hash, pw_salt FROM users WHERE id = ?",
	)
		.bind(user.id)
		.first<{ pw_hash: string; pw_salt: string }>();
	if (!row || !(await hmacVerifyHex(pepper, `${row.pw_salt}:${oldHash}`, row.pw_hash))) {
		return c.json({ ok: false, message: "현재 비밀번호가 일치하지 않습니다." }, 400);
	}
	const salt = randomHex(16);
	const stored = await hmacHex(pepper, `${salt}:${newHash}`);
	await c.env.DB.batch([
		c.env.DB.prepare("UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?").bind(
			stored,
			salt,
			user.id,
		),
		auditStmt(c, user.id, "password_change", user.emp_no, ""),
	]);
	return c.json({ ok: true });
});

// ---------------------------------------------------------------------------
// 관리자 전용 API (/api/admin/*)
// ---------------------------------------------------------------------------
const requireAdmin: MiddlewareHandler<AppEnv> = async (c, next) => {
	const session = await authenticate(c);
	if (!session) {
		return c.json({ ok: false, message: "로그인이 필요합니다." }, 401);
	}
	if (session.user.role !== "admin") {
		return c.json({ ok: false, message: "관리자만 사용할 수 있습니다." }, 403);
	}
	c.set("user", session.user);
	await issueSession(c, session.user.id, session.issuedAt);
	await next();
};
app.use("/api/admin/*", requireAdmin);

// ----- 소속 -----
app.get("/api/admin/departments", async (c) => {
	const rows = await c.env.DB.prepare(
		"SELECT d.id, d.name, d.sort_order AS sortOrder, (SELECT COUNT(*) FROM roster r WHERE r.dept_id = d.id) AS rosterCount, (SELECT COUNT(*) FROM users u WHERE u.dept_id = d.id) AS userCount FROM departments d ORDER BY d.sort_order, d.name",
	).all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

app.post("/api/admin/departments/save", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	const name = text(body.name);
	const sortOrder = toInt(body.sortOrder) ?? 0;
	if (name.length < 1 || name.length > 30) {
		return c.json({ ok: false, message: "소속 이름을 1~30자로 입력해 주세요." }, 400);
	}
	if (sortOrder < 0 || sortOrder > 9999) {
		return c.json({ ok: false, message: "정렬 순서는 0~9999로 입력해 주세요." }, 400);
	}
	try {
		if (id === null) {
			await c.env.DB.batch([
				c.env.DB.prepare("INSERT INTO departments (name, sort_order) VALUES (?, ?)").bind(name, sortOrder),
				auditStmt(c, admin.id, "dept_create", name, ""),
			]);
		} else {
			const found = await c.env.DB.prepare("SELECT id FROM departments WHERE id = ?")
				.bind(id)
				.first<{ id: number }>();
			if (!found) return c.json({ ok: false, message: "소속을 찾을 수 없습니다." }, 404);
			await c.env.DB.batch([
				c.env.DB.prepare("UPDATE departments SET name = ?, sort_order = ? WHERE id = ?").bind(name, sortOrder, id),
				auditStmt(c, admin.id, "dept_update", name, ""),
			]);
		}
	} catch (e) {
		if (e instanceof Error && e.message.includes("UNIQUE")) {
			return c.json({ ok: false, message: "이미 있는 소속 이름입니다." }, 409);
		}
		throw e;
	}
	return c.json({ ok: true });
});

app.post("/api/admin/departments/delete", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	if (id === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const row = await c.env.DB.prepare(
		"SELECT d.name, (SELECT COUNT(*) FROM roster r WHERE r.dept_id = d.id) AS rc, (SELECT COUNT(*) FROM users u WHERE u.dept_id = d.id) AS uc FROM departments d WHERE d.id = ?",
	)
		.bind(id)
		.first<{ name: string; rc: number; uc: number }>();
	if (!row) return c.json({ ok: false, message: "소속을 찾을 수 없습니다." }, 404);
	if (row.rc > 0 || row.uc > 0) {
		return c.json({ ok: false, message: "명부 또는 회원이 있는 소속은 삭제할 수 없습니다." }, 409);
	}
	await c.env.DB.batch([
		c.env.DB.prepare("DELETE FROM departments WHERE id = ?").bind(id),
		auditStmt(c, admin.id, "dept_delete", row.name, ""),
	]);
	return c.json({ ok: true });
});

// ----- 명부 -----
app.post("/api/admin/roster/list", async (c) => {
	const body = await readJson(c);
	const q = text(body.q).toUpperCase();
	const rows = await c.env.DB.prepare(
		"SELECT r.emp_no AS empNo, r.name, r.dept_id AS deptId, d.name AS deptName, u.status AS userStatus, (SELECT COUNT(*) FROM invite_codes i WHERE i.emp_no = r.emp_no AND i.used_at IS NULL AND i.expires_at > datetime('now')) AS activeInvites FROM roster r LEFT JOIN departments d ON d.id = r.dept_id LEFT JOIN users u ON u.emp_no = r.emp_no WHERE ? = '' OR instr(upper(r.emp_no), ?) > 0 OR instr(upper(r.name), ?) > 0 ORDER BY r.emp_no LIMIT 2000",
	)
		.bind(q, q, q)
		.all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

app.post("/api/admin/roster/save", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const empNo = text(body.empNo).toUpperCase();
	const name = text(body.name);
	const deptId = toInt(body.deptId);
	if (!EMP_RE.test(empNo)) {
		return c.json({ ok: false, message: "사번은 영문·숫자 4~20자로 입력해 주세요." }, 400);
	}
	if (name.length < 2 || name.length > 20) {
		return c.json({ ok: false, message: "이름을 2~20자로 입력해 주세요." }, 400);
	}
	if (deptId === null) {
		return c.json({ ok: false, message: "소속을 선택해 주세요." }, 400);
	}
	const dept = await c.env.DB.prepare("SELECT id FROM departments WHERE id = ?")
		.bind(deptId)
		.first<{ id: number }>();
	if (!dept) return c.json({ ok: false, message: "소속을 선택해 주세요." }, 400);
	await c.env.DB.batch([
		c.env.DB.prepare(
			"INSERT INTO roster (emp_no, name, dept_id) VALUES (?, ?, ?) ON CONFLICT(emp_no) DO UPDATE SET name = excluded.name, dept_id = excluded.dept_id",
		).bind(empNo, name, deptId),
		auditStmt(c, admin.id, "roster_save", empNo, name),
	]);
	return c.json({ ok: true });
});

app.post("/api/admin/roster/delete", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const empNo = text(body.empNo).toUpperCase();
	if (!EMP_RE.test(empNo)) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	await c.env.DB.batch([
		c.env.DB.prepare("DELETE FROM invite_codes WHERE emp_no = ?").bind(empNo),
		c.env.DB.prepare("DELETE FROM roster WHERE emp_no = ?").bind(empNo),
		auditStmt(c, admin.id, "roster_delete", empNo, ""),
	]);
	return c.json({ ok: true });
});

// 한 번에 최대 30건 (화면에서 나누어 여러 번 호출)
app.post("/api/admin/roster/import", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const rows = Array.isArray(body.rows) ? (body.rows as unknown[]) : [];
	if (rows.length === 0 || rows.length > MAX_CHUNK) {
		return c.json({ ok: false, message: `한 번에 1~${MAX_CHUNK}건만 처리할 수 있습니다.` }, 400);
	}
	const depts = await c.env.DB.prepare("SELECT id, name FROM departments").all<{
		id: number;
		name: string;
	}>();
	const deptMap = new Map<string, number>();
	for (const d of depts.results) deptMap.set(compact(d.name), d.id);

	const statements: Statement[] = [];
	const errors: { index: number; reason: string }[] = [];
	const seen = new Set<string>();
	rows.forEach((raw, index) => {
		const r: Record<string, unknown> =
			typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
		const empNo = text(r.empNo).toUpperCase();
		const name = text(r.name);
		const deptId = deptMap.get(compact(text(r.deptName)));
		if (!EMP_RE.test(empNo)) {
			errors.push({ index, reason: "사번 형식 오류(영문·숫자 4~20자)" });
		} else if (name.length < 2 || name.length > 20) {
			errors.push({ index, reason: "이름 오류(2~20자)" });
		} else if (deptId === undefined) {
			errors.push({ index, reason: "등록되지 않은 소속 이름(소속을 먼저 등록하세요)" });
		} else if (seen.has(empNo)) {
			errors.push({ index, reason: "같은 묶음 안에서 사번이 중복됨" });
		} else {
			seen.add(empNo);
			statements.push(
				c.env.DB.prepare(
					"INSERT INTO roster (emp_no, name, dept_id) VALUES (?, ?, ?) ON CONFLICT(emp_no) DO UPDATE SET name = excluded.name, dept_id = excluded.dept_id",
				).bind(empNo, name, deptId),
			);
		}
	});
	const saved = statements.length;
	if (saved > 0) {
		statements.push(auditStmt(c, admin.id, "roster_import", `${saved}건`, ""));
		await c.env.DB.batch(statements);
	}
	return c.json({ ok: true, saved, errors });
});

// ----- 초대코드 -----
// 발급 대상(명부에 있고 아직 가입하지 않은 직원)의 사번 목록
app.post("/api/admin/invites/targets", async (c) => {
	const body = await readJson(c);
	const deptId = toInt(body.deptId) ?? 0;
	const rows = await c.env.DB.prepare(
		"SELECT r.emp_no AS empNo FROM roster r LEFT JOIN users u ON u.emp_no = r.emp_no WHERE u.id IS NULL AND (? = 0 OR r.dept_id = ?) ORDER BY r.emp_no LIMIT 3000",
	)
		.bind(deptId, deptId)
		.all<{ empNo: string }>();
	return c.json({ ok: true, empNos: rows.results.map((r) => r.empNo) });
});

// 코드는 암호화된 값만 저장하므로, 발급 직후 응답에서만 원문을 볼 수 있음
app.post("/api/admin/invites/issue", async (c) => {
	const pepper = c.env.PEPPER;
	if (!pepper) {
		return c.json({ ok: false, message: "서버 설정이 완료되지 않았습니다." }, 500);
	}
	const admin = c.get("user");
	const body = await readJson(c);
	const input = Array.isArray(body.empNos) ? (body.empNos as unknown[]) : [];
	const empNos = Array.from(
		new Set(input.map((v) => text(v).toUpperCase()).filter((v) => EMP_RE.test(v))),
	);
	if (empNos.length === 0 || empNos.length > MAX_CHUNK) {
		return c.json({ ok: false, message: `한 번에 1~${MAX_CHUNK}명만 처리할 수 있습니다.` }, 400);
	}
	const marks = empNos.map(() => "?").join(", ");
	const rosterRows = await c.env.DB.prepare(
		`SELECT r.emp_no AS empNo, r.name, d.name AS deptName FROM roster r LEFT JOIN departments d ON d.id = r.dept_id WHERE r.emp_no IN (${marks})`,
	)
		.bind(...empNos)
		.all<{ empNo: string; name: string; deptName: string | null }>();
	const userRows = await c.env.DB.prepare(
		`SELECT emp_no AS empNo FROM users WHERE emp_no IN (${marks})`,
	)
		.bind(...empNos)
		.all<{ empNo: string }>();
	const registered = new Set(userRows.results.map((u) => u.empNo));
	const expRow = await c.env.DB.prepare("SELECT datetime('now', '+7 days') AS exp").first<{
		exp: string;
	}>();
	const expiresAt = expRow ? expRow.exp : "";

	const skipped: { empNo: string; reason: string }[] = [];
	const issued: { empNo: string; name: string; deptName: string | null; code: string; expiresAt: string }[] = [];
	const targets: string[] = [];
	const rosterByNo = new Map(rosterRows.results.map((r) => [r.empNo, r]));
	const statements: Statement[] = [];
	for (const empNo of empNos) {
		const r = rosterByNo.get(empNo);
		if (!r) {
			skipped.push({ empNo, reason: "명부에 없음" });
		} else if (registered.has(empNo)) {
			skipped.push({ empNo, reason: "이미 가입 신청됨" });
		} else {
			const code = makeInviteCode();
			const codeHash = await hmacHex(pepper, `invite:${empNo}:${code}`);
			targets.push(empNo);
			issued.push({ empNo, name: r.name, deptName: r.deptName, code, expiresAt });
			statements.push(
				c.env.DB.prepare(
					"INSERT INTO invite_codes (emp_no, code_hash, expires_at) VALUES (?, ?, ?)",
				).bind(empNo, codeHash, expiresAt),
			);
		}
	}
	if (targets.length > 0) {
		const delMarks = targets.map(() => "?").join(", ");
		// 기존 미사용 코드는 모두 무효 처리(삭제)한 뒤 새 코드 저장
		statements.unshift(
			c.env.DB.prepare(
				`DELETE FROM invite_codes WHERE used_at IS NULL AND emp_no IN (${delMarks})`,
			).bind(...targets),
		);
		statements.push(auditStmt(c, admin.id, "invite_issue", `${targets.length}명`, ""));
		await c.env.DB.batch(statements);
	}
	return c.json({ ok: true, issued, skipped });
});

// ----- 회원 -----
app.get("/api/admin/users", async (c) => {
	const rows = await c.env.DB.prepare(
		"SELECT u.id, u.emp_no AS empNo, u.name, d.name AS deptName, u.role, u.status, u.created_at AS createdAt, u.last_login_at AS lastLoginAt FROM users u LEFT JOIN departments d ON d.id = u.dept_id ORDER BY CASE u.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, u.created_at DESC LIMIT 2000",
	).all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

type TargetUser = { id: number; emp_no: string; name: string; status: string; role: string };
async function findTarget(c: Context<AppEnv>, id: number | null): Promise<TargetUser | null> {
	if (id === null) return null;
	return c.env.DB.prepare("SELECT id, emp_no, name, status, role FROM users WHERE id = ?")
		.bind(id)
		.first<TargetUser>();
}

app.post("/api/admin/users/status", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const target = await findTarget(c, toInt(body.id));
	const next = text(body.status);
	if (!target) return c.json({ ok: false, message: "회원을 찾을 수 없습니다." }, 404);
	if (target.id === admin.id) {
		return c.json({ ok: false, message: "본인 계정은 변경할 수 없습니다." }, 400);
	}
	if (next !== "approved" && next !== "suspended") {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	if (target.status === "pending" && next === "suspended") {
		return c.json({ ok: false, message: "승인대기 회원은 정지할 수 없습니다. 거절을 이용해 주세요." }, 400);
	}
	if (target.status === next) return c.json({ ok: true });
	const action = next === "approved" ? (target.status === "pending" ? "user_approve" : "user_unsuspend") : "user_suspend";
	await c.env.DB.batch([
		c.env.DB.prepare("UPDATE users SET status = ? WHERE id = ?").bind(next, target.id),
		auditStmt(c, admin.id, action, target.emp_no, target.name),
	]);
	return c.json({ ok: true });
});

// 승인대기 회원 거절 (삭제하면 올바른 정보로 다시 신청할 수 있음)
app.post("/api/admin/users/reject", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const target = await findTarget(c, toInt(body.id));
	if (!target) return c.json({ ok: false, message: "회원을 찾을 수 없습니다." }, 404);
	if (target.status !== "pending") {
		return c.json({ ok: false, message: "승인대기 회원만 거절할 수 있습니다." }, 400);
	}
	await c.env.DB.batch([
		c.env.DB.prepare("DELETE FROM users WHERE id = ? AND status = 'pending'").bind(target.id),
		auditStmt(c, admin.id, "user_reject", target.emp_no, target.name),
	]);
	return c.json({ ok: true });
});

app.post("/api/admin/users/role", async (c) => {
	const admin = c.get("user");
	const body = await readJson(c);
	const target = await findTarget(c, toInt(body.id));
	const role = text(body.role);
	if (!target) return c.json({ ok: false, message: "회원을 찾을 수 없습니다." }, 404);
	if (target.id === admin.id) {
		return c.json({ ok: false, message: "본인 권한은 변경할 수 없습니다." }, 400);
	}
	if (role !== "user" && role !== "admin") {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	if (target.status !== "approved") {
		return c.json({ ok: false, message: "승인된 회원만 권한을 변경할 수 있습니다." }, 400);
	}
	await c.env.DB.batch([
		c.env.DB.prepare("UPDATE users SET role = ? WHERE id = ?").bind(role, target.id),
		auditStmt(c, admin.id, "role_change", target.emp_no, role),
	]);
	return c.json({ ok: true });
});

// 임시 비밀번호는 관리자 화면에서 만들어 변환값만 전달 (서버는 원문을 알 수 없음)
app.post("/api/admin/users/reset-password", async (c) => {
	const pepper = c.env.PEPPER;
	if (!pepper) {
		return c.json({ ok: false, message: "서버 설정이 완료되지 않았습니다." }, 500);
	}
	const admin = c.get("user");
	const body = await readJson(c);
	const target = await findTarget(c, toInt(body.id));
	const pwHash = text(body.pwHash);
	if (!target) return c.json({ ok: false, message: "회원을 찾을 수 없습니다." }, 404);
	if (target.id === admin.id) {
		return c.json({ ok: false, message: "본인 비밀번호는 마이 화면에서 변경해 주세요." }, 400);
	}
	if (!HASH_RE.test(pwHash)) {
		return c.json({ ok: false, message: "비밀번호 처리 오류입니다." }, 400);
	}
	const salt = randomHex(16);
	const stored = await hmacHex(pepper, `${salt}:${pwHash}`);
	await c.env.DB.batch([
		c.env.DB.prepare(
			"UPDATE users SET pw_hash = ?, pw_salt = ?, fail_count = 0, locked_until = NULL WHERE id = ?",
		).bind(stored, salt, target.id),
		auditStmt(c, admin.id, "password_reset", target.emp_no, target.name),
	]);
	return c.json({ ok: true });
});

// ----- 처리 이력 -----
app.get("/api/admin/audit", async (c) => {
	const rows = await c.env.DB.prepare(
		"SELECT a.id, a.action, a.target, a.detail, a.created_at AS createdAt, u.name AS actorName FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT 100",
	).all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

// ---------------------------------------------------------------------------
// 게시글 (비품나눔·직원거래)
// ---------------------------------------------------------------------------
const PAGE_SIZE = 20;

function isPostBoard(value: string): value is "supply" | "trade" {
	return value === "supply" || value === "trade";
}

type PostRow = {
	id: number;
	board: string;
	title: string;
	body: string;
	category: string | null;
	price: number | null;
	place: string | null;
	status: string;
	hidden: number;
	authorId: number;
	createdAt: string;
	updatedAt: string;
	authorName: string;
	authorDept: string | null;
};

// 목록 (20개씩, 마지막 글 번호를 넘겨 다음 쪽을 요청)
app.post("/api/posts/list", requireAuth, async (c) => {
	const body = await readJson(c);
	const board = text(body.board);
	if (!isPostBoard(board)) {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	const beforeId = toInt(body.beforeId) ?? 0;
	const status = text(body.status);
	if (status !== "" && status !== "open" && status !== "reserved" && status !== "done") {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	const q = text(body.q).slice(0, 30);
	const rows = await c.env.DB.prepare(
		"SELECT p.id, p.title, p.category, p.price, p.place, p.status, p.created_at AS createdAt, u.name AS authorName, d.name AS authorDept, (SELECT MIN(i.id) FROM post_images i WHERE i.post_id = p.id) AS thumbId, (SELECT COUNT(*) FROM post_images i WHERE i.post_id = p.id) AS imageCount FROM posts p JOIN users u ON u.id = p.author_id LEFT JOIN departments d ON d.id = u.dept_id WHERE p.board = ? AND p.hidden = 0 AND (? = 0 OR p.id < ?) AND (? = '' OR p.status = ?) AND (? = '' OR instr(lower(p.title), lower(?)) > 0 OR instr(lower(p.body), lower(?)) > 0) ORDER BY p.id DESC LIMIT ?",
	)
		.bind(board, beforeId, beforeId, status, status, q, q, q, PAGE_SIZE + 1)
		.all<{ id: number }>();
	const hasMore = rows.results.length > PAGE_SIZE;
	const page = hasMore ? rows.results.slice(0, PAGE_SIZE) : rows.results;
	const last = page[page.length - 1];
	return c.json({
		ok: true,
		rows: page,
		nextBeforeId: hasMore && last ? last.id : null,
	});
});

// 상세
app.post("/api/posts/get", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	if (id === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const post = await c.env.DB.prepare(
		"SELECT p.id, p.board, p.title, p.body, p.category, p.price, p.place, p.status, p.hidden, p.author_id AS authorId, p.created_at AS createdAt, p.updated_at AS updatedAt, u.name AS authorName, d.name AS authorDept FROM posts p JOIN users u ON u.id = p.author_id LEFT JOIN departments d ON d.id = u.dept_id WHERE p.id = ?",
	)
		.bind(id)
		.first<PostRow>();
	const mine = !!post && post.authorId === user.id;
	const isAdmin = user.role === "admin";
	if (!post || (post.hidden === 1 && !mine && !isAdmin)) {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	const images = await c.env.DB.prepare(
		"SELECT id FROM post_images WHERE post_id = ? ORDER BY seq, id",
	)
		.bind(id)
		.all<{ id: number }>();
	return c.json({
		ok: true,
		post: {
			id: post.id,
			board: post.board,
			title: post.title,
			body: post.body,
			category: post.category,
			price: post.price,
			place: post.place,
			status: post.status,
			hidden: post.hidden === 1,
			authorId: post.authorId,
			authorName: post.authorName,
			authorDept: post.authorDept,
			createdAt: post.createdAt,
			updatedAt: post.updatedAt,
			images: images.results.map((r) => r.id),
			mine,
			canDelete: mine || isAdmin,
		},
	});
});

// 글 저장 (id가 없으면 새 글, 있으면 본인 글 수정)
app.post("/api/posts/save", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	const title = text(body.title);
	const content = text(body.body);
	const place = text(body.place);
	const category = text(body.category);

	let board = text(body.board);
	let existing: { board: string; author_id: number } | null = null;
	if (id !== null) {
		existing = await c.env.DB.prepare("SELECT board, author_id FROM posts WHERE id = ?")
			.bind(id)
			.first<{ board: string; author_id: number }>();
		if (!existing) return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
		if (existing.author_id !== user.id) {
			return c.json({ ok: false, message: "본인 글만 수정할 수 있습니다." }, 403);
		}
		board = existing.board;
	}
	if (!isPostBoard(board)) {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	if (title.length < 2 || title.length > 60) {
		return c.json({ ok: false, message: "제목을 2~60자로 입력해 주세요." }, 400);
	}
	if (content.length < 1 || content.length > 2000) {
		return c.json({ ok: false, message: "내용을 1~2000자로 입력해 주세요." }, 400);
	}
	if (place.length > 40) {
		return c.json({ ok: false, message: "장소는 40자 이내로 입력해 주세요." }, 400);
	}
	const list = CATEGORIES[board] ?? [];
	if (!list.includes(category)) {
		return c.json({ ok: false, message: "분류를 선택해 주세요." }, 400);
	}
	let price: number | null = null;
	if (board === "trade") {
		price = toInt(body.price);
		if (price === null || price < 0 || price > 99999999) {
			return c.json({ ok: false, message: "가격을 0~99,999,999원으로 입력해 주세요." }, 400);
		}
	}

	if (id === null) {
		const today = await c.env.DB.prepare(
			"SELECT COUNT(*) AS n FROM posts WHERE author_id = ? AND created_at > datetime('now', '-1 day')",
		)
			.bind(user.id)
			.first<{ n: number }>();
		if (today && today.n >= MAX_POSTS_PER_DAY) {
			return c.json({ ok: false, message: "하루에 작성할 수 있는 글 수를 넘었습니다." }, 429);
		}
		const created = await c.env.DB.prepare(
			"INSERT INTO posts (board, author_id, title, body, category, price, place) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
		)
			.bind(board, user.id, title, content, category, price, place)
			.first<{ id: number }>();
		if (!created) throw new Error("insert failed");
		return c.json({ ok: true, id: created.id });
	}
	await c.env.DB.prepare(
		"UPDATE posts SET title = ?, body = ?, category = ?, price = ?, place = ?, updated_at = datetime('now') WHERE id = ? AND author_id = ?",
	)
		.bind(title, content, category, price, place, id, user.id)
		.run();
	return c.json({ ok: true, id });
});

// 사진 추가 (브라우저에서 압축한 JPEG를 글자(base64)로 받아 그대로 저장)
app.post("/api/posts/image", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	const data = typeof body.data === "string" ? body.data : "";
	const thumb = typeof body.thumb === "string" ? body.thumb : "";
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const valid = (s: string, max: number) =>
		s.length > 100 && s.length <= max && s.startsWith("/9j/") && BASE64_RE.test(s);
	if (!valid(data, MAX_IMAGE_B64) || !valid(thumb, MAX_THUMB_B64)) {
		return c.json({ ok: false, message: "사진 형식 또는 용량이 올바르지 않습니다." }, 400);
	}
	const post = await c.env.DB.prepare("SELECT author_id FROM posts WHERE id = ?")
		.bind(postId)
		.first<{ author_id: number }>();
	if (!post) return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	if (post.author_id !== user.id) {
		return c.json({ ok: false, message: "본인 글에만 사진을 추가할 수 있습니다." }, 403);
	}
	const count = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM post_images WHERE post_id = ?")
		.bind(postId)
		.first<{ n: number }>();
	const n = count ? count.n : 0;
	if (n >= MAX_IMAGES) {
		return c.json({ ok: false, message: `사진은 최대 ${MAX_IMAGES}장까지 올릴 수 있습니다.` }, 400);
	}
	const created = await c.env.DB.prepare(
		"INSERT INTO post_images (post_id, seq, data, thumb) VALUES (?, ?, ?, ?) RETURNING id",
	)
		.bind(postId, n, data, thumb)
		.first<{ id: number }>();
	return c.json({ ok: true, id: created ? created.id : null });
});

app.post("/api/posts/image-delete", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const imageId = toInt(body.imageId);
	if (imageId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const row = await c.env.DB.prepare(
		"SELECT p.author_id AS authorId FROM post_images i JOIN posts p ON p.id = i.post_id WHERE i.id = ?",
	)
		.bind(imageId)
		.first<{ authorId: number }>();
	if (!row) return c.json({ ok: false, message: "사진을 찾을 수 없습니다." }, 404);
	if (row.authorId !== user.id) {
		return c.json({ ok: false, message: "본인 글의 사진만 삭제할 수 있습니다." }, 403);
	}
	await c.env.DB.prepare("DELETE FROM post_images WHERE id = ?").bind(imageId).run();
	return c.json({ ok: true });
});

// 상태 변경 (작성자 본인)
app.post("/api/posts/status", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	const status = text(body.status);
	if (id === null || (status !== "open" && status !== "reserved" && status !== "done")) {
		return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	}
	const post = await c.env.DB.prepare("SELECT author_id FROM posts WHERE id = ?")
		.bind(id)
		.first<{ author_id: number }>();
	if (!post) return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	if (post.author_id !== user.id) {
		return c.json({ ok: false, message: "본인 글만 상태를 바꿀 수 있습니다." }, 403);
	}
	await c.env.DB.prepare(
		"UPDATE posts SET status = ?, reserved_user_id = CASE WHEN ? = 'open' THEN NULL ELSE reserved_user_id END, updated_at = datetime('now') WHERE id = ?",
	)
		.bind(status, status, id)
		.run();
	return c.json({ ok: true });
});

// 삭제 (작성자 본인 또는 관리자)
app.post("/api/posts/delete", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	if (id === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const post = await c.env.DB.prepare("SELECT author_id, title FROM posts WHERE id = ?")
		.bind(id)
		.first<{ author_id: number; title: string }>();
	if (!post) return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	const mine = post.author_id === user.id;
	if (!mine && user.role !== "admin") {
		return c.json({ ok: false, message: "삭제 권한이 없습니다." }, 403);
	}
	const statements: Statement[] = [
		c.env.DB.prepare("DELETE FROM post_images WHERE post_id = ?").bind(id),
		c.env.DB.prepare("DELETE FROM comments WHERE post_id = ?").bind(id),
		c.env.DB.prepare("DELETE FROM applications WHERE post_id = ?").bind(id),
		c.env.DB.prepare("DELETE FROM likes WHERE post_id = ?").bind(id),
		c.env.DB.prepare("DELETE FROM posts WHERE id = ?").bind(id),
	];
	if (!mine) {
		statements.push(auditStmt(c, user.id, "post_delete", String(id), post.title));
	}
	await c.env.DB.batch(statements);
	return c.json({ ok: true });
});

// 사진 보기: 로그인한 직원만, 같은 사진은 기기에 저장해 다시 받지 않음
async function serveImage(c: Context<AppEnv>, column: "data" | "thumb") {
	const user = c.get("user");
	const id = toInt(c.req.param("id"));
	if (id === null) return c.json({ ok: false }, 404);
	const sql =
		column === "data"
			? "SELECT i.data AS img FROM post_images i JOIN posts p ON p.id = i.post_id WHERE i.id = ? AND (p.hidden = 0 OR p.author_id = ? OR ? = 'admin')"
			: "SELECT i.thumb AS img FROM post_images i JOIN posts p ON p.id = i.post_id WHERE i.id = ? AND (p.hidden = 0 OR p.author_id = ? OR ? = 'admin')";
	const row = await c.env.DB.prepare(sql)
		.bind(id, user.id, user.role)
		.first<{ img: string }>();
	if (!row || typeof row.img !== "string") return c.json({ ok: false }, 404);
	return new Response(decodeBase64(row.img), {
		headers: {
			"Content-Type": "image/jpeg",
			"Cache-Control": "private, max-age=31536000, immutable",
			"X-Content-Type-Options": "nosniff",
		},
	});
}
app.get("/api/img/:id", requireAuth, (c) => serveImage(c, "data"));
app.get("/api/thumb/:id", requireAuth, (c) => serveImage(c, "thumb"));

// ---------------------------------------------------------------------------
// 4-B: 댓글 (문의)
// ---------------------------------------------------------------------------
const MAX_COMMENTS_PER_DAY = 100;

app.post("/api/comments/list", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const post = await c.env.DB.prepare(
		"SELECT id, author_id AS authorId, hidden FROM posts WHERE id = ?",
	)
		.bind(postId)
		.first<{ id: number; authorId: number; hidden: number }>();
	if (!post || (post.hidden === 1 && post.authorId !== user.id && user.role !== "admin")) {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	const rows = await c.env.DB.prepare(
		"SELECT c.id, c.post_id AS postId, c.author_id AS authorId, c.body, c.created_at AS createdAt, u.name AS authorName, d.name AS authorDept FROM comments c JOIN users u ON u.id = c.author_id LEFT JOIN departments d ON d.id = u.dept_id WHERE c.post_id = ? AND c.hidden = 0 ORDER BY c.id ASC LIMIT 200",
	)
		.bind(postId)
		.all<{
			id: number;
			postId: number;
			authorId: number;
			body: string;
			createdAt: string;
			authorName: string;
			authorDept: string | null;
		}>();
	const isAdmin = user.role === "admin";
	return c.json({
		ok: true,
		rows: rows.results.map((r) => ({
			...r,
			mine: r.authorId === user.id,
			canDelete: r.authorId === user.id || isAdmin,
			isPostAuthor: r.authorId === post.authorId,
		})),
	});
});

app.post("/api/comments/create", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	const content = text(body.body);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	if (content.length < 1 || content.length > 500) {
		return c.json({ ok: false, message: "댓글은 1~500자로 입력해 주세요." }, 400);
	}
	const post = await c.env.DB.prepare("SELECT id, hidden FROM posts WHERE id = ?")
		.bind(postId)
		.first<{ id: number; hidden: number }>();
	if (!post || post.hidden === 1) {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	const today = await c.env.DB.prepare(
		"SELECT COUNT(*) AS n FROM comments WHERE author_id = ? AND created_at > datetime('now', '-1 day')",
	)
		.bind(user.id)
		.first<{ n: number }>();
	if (today && today.n >= MAX_COMMENTS_PER_DAY) {
		return c.json({ ok: false, message: "하루에 작성할 수 있는 댓글 수를 넘었습니다." }, 429);
	}
	const created = await c.env.DB.prepare(
		"INSERT INTO comments (post_id, author_id, body) VALUES (?, ?, ?) RETURNING id",
	)
		.bind(postId, user.id, content)
		.first<{ id: number }>();
	return c.json({ ok: true, id: created ? created.id : null });
});

app.post("/api/comments/delete", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	if (id === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const row = await c.env.DB.prepare(
		"SELECT id, author_id AS authorId, body FROM comments WHERE id = ?",
	)
		.bind(id)
		.first<{ id: number; authorId: number; body: string }>();
	if (!row) return c.json({ ok: false, message: "댓글을 찾을 수 없습니다." }, 404);
	const mine = row.authorId === user.id;
	if (!mine && user.role !== "admin") {
		return c.json({ ok: false, message: "삭제 권한이 없습니다." }, 403);
	}
	const statements: Statement[] = [
		c.env.DB.prepare("DELETE FROM comments WHERE id = ?").bind(id),
	];
	if (!mine) {
		statements.push(auditStmt(c, user.id, "comment_delete", String(id), row.body.slice(0, 50)));
	}
	await c.env.DB.batch(statements);
	return c.json({ ok: true });
});

// ---------------------------------------------------------------------------
// 4-B: 비품 신청 · 선정 · 인수확인
// ---------------------------------------------------------------------------
type AppRowDb = {
	id: number;
	postId: number;
	applicantId: number;
	applicantName: string;
	applicantDept: string | null;
	message: string | null;
	status: string;
	createdAt: string;
};

app.post("/api/applications/list", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const post = await c.env.DB.prepare(
		"SELECT id, board, author_id AS authorId, hidden FROM posts WHERE id = ?",
	)
		.bind(postId)
		.first<{ id: number; board: string; authorId: number; hidden: number }>();
	if (!post || post.board !== "supply" || (post.hidden === 1 && post.authorId !== user.id && user.role !== "admin")) {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	const countRow = await c.env.DB.prepare(
		"SELECT COUNT(*) AS n FROM applications WHERE post_id = ?",
	)
		.bind(postId)
		.first<{ n: number }>();
	const count = countRow ? countRow.n : 0;

	if (post.authorId === user.id) {
		const rows = await c.env.DB.prepare(
			"SELECT a.id, a.post_id AS postId, a.applicant_id AS applicantId, u.name AS applicantName, d.name AS applicantDept, a.message, a.status, a.created_at AS createdAt FROM applications a JOIN users u ON u.id = a.applicant_id LEFT JOIN departments d ON d.id = u.dept_id WHERE a.post_id = ? ORDER BY a.id ASC LIMIT 100",
		)
			.bind(postId)
			.all<AppRowDb>();
		return c.json({ ok: true, count, myApp: null, rows: rows.results });
	}
	const myApp = await c.env.DB.prepare(
		"SELECT a.id, a.post_id AS postId, a.applicant_id AS applicantId, u.name AS applicantName, d.name AS applicantDept, a.message, a.status, a.created_at AS createdAt FROM applications a JOIN users u ON u.id = a.applicant_id LEFT JOIN departments d ON d.id = u.dept_id WHERE a.post_id = ? AND a.applicant_id = ?",
	)
		.bind(postId, user.id)
		.first<AppRowDb>();
	return c.json({ ok: true, count, myApp: myApp ?? null, rows: [] });
});

app.post("/api/applications/apply", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	const message = text(body.message);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	if (message.length > 200) {
		return c.json({ ok: false, message: "신청 메시지는 200자 이내로 입력해 주세요." }, 400);
	}
	const post = await c.env.DB.prepare(
		"SELECT id, board, author_id AS authorId, status, hidden FROM posts WHERE id = ?",
	)
		.bind(postId)
		.first<{ id: number; board: string; authorId: number; status: string; hidden: number }>();
	if (!post || post.board !== "supply" || post.hidden === 1) {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	if (post.authorId === user.id) {
		return c.json({ ok: false, message: "본인이 작성한 글에는 신청할 수 없습니다." }, 400);
	}
	if (post.status !== "open") {
		return c.json({ ok: false, message: "현재 신청할 수 없는 상태입니다." }, 409);
	}
	try {
		await c.env.DB.prepare(
			"INSERT INTO applications (post_id, applicant_id, message, status) VALUES (?, ?, ?, 'applied')",
		)
			.bind(postId, user.id, message)
			.run();
	} catch (e) {
		if (e instanceof Error && e.message.includes("UNIQUE")) {
			return c.json({ ok: false, message: "이미 신청한 비품입니다." }, 409);
		}
		throw e;
	}
	return c.json({ ok: true });
});

app.post("/api/applications/cancel", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const appRow = await c.env.DB.prepare(
		"SELECT id, status FROM applications WHERE post_id = ? AND applicant_id = ?",
	)
		.bind(postId, user.id)
		.first<{ id: number; status: string }>();
	if (!appRow) return c.json({ ok: false, message: "신청 내역을 찾을 수 없습니다." }, 404);
	if (appRow.status !== "applied") {
		return c.json({ ok: false, message: "신청 대기 상태에서만 취소할 수 있습니다." }, 409);
	}
	await c.env.DB.prepare("DELETE FROM applications WHERE id = ?").bind(appRow.id).run();
	return c.json({ ok: true });
});

app.post("/api/applications/select", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const id = toInt(body.id);
	if (id === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const row = await c.env.DB.prepare(
		"SELECT a.id, a.post_id AS postId, a.applicant_id AS applicantId, a.status, p.board, p.author_id AS authorId, p.status AS postStatus FROM applications a JOIN posts p ON p.id = a.post_id WHERE a.id = ?",
	)
		.bind(id)
		.first<{
			id: number;
			postId: number;
			applicantId: number;
			status: string;
			board: string;
			authorId: number;
			postStatus: string;
		}>();
	if (!row || row.board !== "supply") {
		return c.json({ ok: false, message: "신청 내역을 찾을 수 없습니다." }, 404);
	}
	if (row.authorId !== user.id) {
		return c.json({ ok: false, message: "작성자만 선정할 수 있습니다." }, 403);
	}
	if (row.postStatus !== "open") {
		return c.json({ ok: false, message: "나눔중 상태에서만 선정할 수 있습니다." }, 409);
	}
	await c.env.DB.batch([
		c.env.DB.prepare("UPDATE applications SET status = 'selected' WHERE id = ?").bind(row.id),
		c.env.DB.prepare(
			"UPDATE applications SET status = 'rejected' WHERE post_id = ? AND id != ? AND status = 'applied'",
		).bind(row.postId, row.id),
		c.env.DB.prepare(
			"UPDATE posts SET status = 'reserved', reserved_user_id = ?, updated_at = datetime('now') WHERE id = ?",
		).bind(row.applicantId, row.postId),
	]);
	return c.json({ ok: true });
});

app.post("/api/applications/receive", requireAuth, async (c) => {
	const user = c.get("user");
	const body = await readJson(c);
	const postId = toInt(body.postId);
	if (postId === null) return c.json({ ok: false, message: "잘못된 요청입니다." }, 400);
	const post = await c.env.DB.prepare(
		"SELECT id, board, author_id AS authorId, status FROM posts WHERE id = ?",
	)
		.bind(postId)
		.first<{ id: number; board: string; authorId: number; status: string }>();
	if (!post || post.board !== "supply") {
		return c.json({ ok: false, message: "게시글을 찾을 수 없습니다." }, 404);
	}
	if (post.status !== "reserved") {
		return c.json({ ok: false, message: "예약중 상태에서만 인수확인할 수 있습니다." }, 409);
	}
	const selected = await c.env.DB.prepare(
		"SELECT id, applicant_id AS applicantId FROM applications WHERE post_id = ? AND status = 'selected'",
	)
		.bind(postId)
		.first<{ id: number; applicantId: number }>();
	if (!selected) {
		return c.json({ ok: false, message: "선정된 신청자가 없습니다." }, 409);
	}
	if (post.authorId !== user.id && selected.applicantId !== user.id) {
		return c.json({ ok: false, message: "작성자 또는 선정된 신청자만 인수확인할 수 있습니다." }, 403);
	}
	await c.env.DB.batch([
		c.env.DB.prepare("UPDATE applications SET status = 'received' WHERE id = ?").bind(selected.id),
		c.env.DB.prepare(
			"UPDATE posts SET status = 'done', updated_at = datetime('now') WHERE id = ?",
		).bind(postId),
	]);
	return c.json({ ok: true });
});

// ---------------------------------------------------------------------------
// 4-B: 마이 탭 (내 글 · 내 신청)
// ---------------------------------------------------------------------------
app.get("/api/my/posts", requireAuth, async (c) => {
	const user = c.get("user");
	const rows = await c.env.DB.prepare(
		"SELECT p.id, p.board, p.title, p.category, p.price, p.place, p.status, p.created_at AS createdAt, (SELECT MIN(i.id) FROM post_images i WHERE i.post_id = p.id) AS thumbId, (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id AND c.hidden = 0) AS commentCount, (SELECT COUNT(*) FROM applications a WHERE a.post_id = p.id) AS appCount FROM posts p WHERE p.author_id = ? ORDER BY p.id DESC LIMIT 100",
	)
		.bind(user.id)
		.all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

app.get("/api/my/applications", requireAuth, async (c) => {
	const user = c.get("user");
	const rows = await c.env.DB.prepare(
		"SELECT a.id, a.post_id AS postId, a.message, a.status, a.created_at AS createdAt, p.title AS postTitle, p.status AS postStatus, p.place AS postPlace, u.name AS authorName, d.name AS authorDept, (SELECT MIN(i.id) FROM post_images i WHERE i.post_id = p.id) AS thumbId FROM applications a JOIN posts p ON p.id = a.post_id JOIN users u ON u.id = p.author_id LEFT JOIN departments d ON d.id = u.dept_id WHERE a.applicant_id = ? ORDER BY a.id DESC LIMIT 100",
	)
		.bind(user.id)
		.all<Record<string, unknown>>();
	return c.json({ ok: true, rows: rows.results });
});

export default app;

