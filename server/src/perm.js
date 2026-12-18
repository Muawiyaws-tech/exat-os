// Server-side copy of EXAT OS permission rules. The browser hides what a user cannot do;
// this module decides what the server sends and accepts, so the rules hold even if the UI is bypassed.
export const MAIN = 'المكتب الرئيسي – إدلب';
export const STAGES = ['writing', 'shooting', 'editing', 'review', 'publishing', 'done'];
export const ALL_PAGES = ['dashboard', 'tasks', 'mine', 'clients', 'team', 'calendar', 'reports', 'finance', 'assets', 'assistant'];
export const ALL_ACTIONS = ['taskManage', 'taskProgress', 'collaborate', 'planManage', 'clientManage', 'teamManage', 'financeManage', 'branchManage', 'assetManage'];

export function template(role, office = MAIN) {
  if (role === 'admin') return { role, scope: 'all', office, pages: [...ALL_PAGES], actions: [...ALL_ACTIONS] };
  if (role === 'production') return { role, scope: 'branch', office, pages: ['dashboard', 'tasks', 'mine', 'clients', 'team', 'calendar', 'reports'], actions: ['taskManage', 'taskProgress', 'collaborate', 'planManage'] };
  if (role === 'financial') return { role, scope: 'all', office, pages: ['finance', 'assets'], actions: ['financeManage', 'assetManage'] };
  if (role === 'publishing') return { role, scope: 'branch', office, pages: ['clients', 'tasks', 'mine', 'calendar'], actions: ['taskProgress', 'collaborate'] };
  return { role: 'staff', scope: 'mine', office, pages: ['mine', 'calendar'], actions: ['taskProgress', 'collaborate'] };
}

export function employeeAccess(member, accessProfiles) {
  const custom = accessProfiles?.[member.id] || accessProfiles?.[String(member.id)];
  if (custom && Array.isArray(custom.pages) && Array.isArray(custom.actions)) {
    return { ...custom, pages: custom.pages.map((p) => (p === 'planning' ? 'clients' : p)) };
  }
  const r = member.role;
  const role = r === 'مدير الإنتاج' ? 'production'
    : r === 'المدير المالي' || r === 'مدير مالي' ? 'financial'
    : ['مدير النشر والتسليم', 'مدير النشر', 'مدير التسليم'].includes(r) ? 'publishing'
    : 'staff';
  return template(role, member.office || MAIN);
}

// Build an access context for one signed-in user from the current data.
export function accessFor(user, team, accessProfiles) {
  if (user.role === 'owner' || user.role === 'admin') {
    return { admin: true, member: null, profile: template('admin') };
  }
  const member = team.find((m) => Number(m.id) === Number(user.member_id)) || null;
  // An account with no linked team member gets no data at all.
  const profile = member ? employeeAccess(member, accessProfiles) : { role: 'staff', scope: 'mine', office: MAIN, pages: [], actions: [] };
  return { admin: false, member, profile };
}

export function canPage(ctx, p) {
  if (ctx.admin) return true;
  if (p === 'access' || p === 'settings') return false;
  const a = ctx.profile;
  if (p === 'assets' && (!['admin', 'financial'].includes(a.role) || a.scope !== 'all')) return false;
  if (p === 'finance' && a.scope !== 'all') return false;
  return a.pages.includes(p);
}

export function canAction(ctx, k) {
  if (ctx.admin) return true;
  const a = ctx.profile;
  if (k === 'assetManage' && !canPage(ctx, 'assets')) return false;
  if ((k === 'taskManage' && a.scope === 'mine') || (k === 'planManage' && (!canPage(ctx, 'clients') || a.scope === 'mine' || !a.actions.includes('taskManage')))) return false;
  if ((k === 'financeManage' && !canPage(ctx, 'finance')) || (k === 'clientManage' && !canPage(ctx, 'clients')) || (k === 'teamManage' && !canPage(ctx, 'team'))) return false;
  if (['clientManage', 'teamManage', 'financeManage'].includes(k) && (!canPage(ctx, 'finance') || a.scope !== 'all')) return false;
  if (k === 'branchManage' && a.scope !== 'all') return false;
  return a.actions.includes(k);
}

const taskOffice = (t) => t.office || MAIN;

export function allowedTask(ctx, t) {
  if (!t) return false;
  if (ctx.admin) return true;
  const a = ctx.profile;
  return a.scope === 'all' || (a.scope === 'branch' && taskOffice(t) === a.office) || (a.scope === 'mine' && !!ctx.member && t.member === ctx.member.name);
}

export function allowedMember(ctx, m) {
  if (ctx.admin) return true;
  const a = ctx.profile;
  return a.scope === 'all' || (a.scope === 'branch' && (m.office || MAIN) === a.office) || (a.scope === 'mine' && !!ctx.member && Number(m.id) === Number(ctx.member.id));
}

export const hasTaskView = (ctx) => ['dashboard', 'tasks', 'mine', 'calendar', 'clients', 'team'].some((p) => canPage(ctx, p));

const PAY_FIELDS = ['rate', 'wageUnit', 'payStart', 'payEnd', 'salary', 'wage'];
const CLIENT_MONEY = ['rate'];

// Filter the full data set down to what this user may receive.
export function visibleData(ctx, d) {
  if (ctx.admin) return d;
  const out = {};
  const finance = canPage(ctx, 'finance');
  const a = ctx.profile;
  const tasks = (d.tasks || []).filter((t) => allowedTask(ctx, t));
  out.tasks = tasks;
  let clients = d.clients || [];
  if (a.scope !== 'all') {
    const names = new Set(tasks.map((t) => t.client));
    const plan = a.scope === 'branch' && canAction(ctx, 'planManage');
    clients = clients.filter((c) => names.has(c.name) || plan).map((c) => (names.has(c.name) ? c : {
      id: c.id, name: c.name, sector: c.sector, quota: c.quota, color: c.color, state: c.state, contract: c.contract,
      contractEnd: c.contractEnd, services: c.services, logo: c.logo, rate: null, _partial: true,
    }));
  }
  if (!finance) clients = clients.map((c) => strip(c, CLIENT_MONEY));
  out.clients = clients;
  let team = (d.team || []).filter((m) => allowedMember(ctx, m));
  if (!finance) team = team.map((m) => strip(m, PAY_FIELDS));
  out.team = team;
  const teamIds = new Set(team.map((m) => Number(m.id)));
  const taskIds = new Set(tasks.map((t) => t.id));
  out.history = (d.history || []).filter((h) => teamIds.has(Number(h.memberId)) && taskIds.has(h.taskId));
  for (const k of ['expenses', 'workUnits', 'payments', 'adjustments']) out[k] = finance ? d[k] || [] : [];
  out.assets = canPage(ctx, 'assets') ? d.assets || [] : [];
  out.offices = d.offices;
  out.specialties = d.specialties;
  const own = ctx.member ? d.accessProfiles?.[ctx.member.id] : null;
  out.accessProfiles = own ? { [ctx.member.id]: own } : {};
  out.rolesSeeded = d.rolesSeeded;
  return out;
}

function strip(o, keys) {
  const c = { ...o };
  for (const k of keys) if (k in c) c[k] = null;
  return c;
}

const sameJson = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

// Decide whether one write is allowed. `prev` is the stored record (or null), `next` the new value (or null = delete).
// Returns null when allowed, otherwise a short reason.
export function checkWrite(ctx, coll, prev, next) {
  if (ctx.admin) return null;
  const finance = ['expenses', 'workUnits', 'payments', 'adjustments'];
  if (finance.includes(coll)) return canAction(ctx, 'financeManage') ? null : 'finance';
  if (coll === 'assets') return canAction(ctx, 'assetManage') ? null : 'assets';
  if (coll === 'clients') {
    if (!canAction(ctx, 'clientManage')) return 'clients';
    return null;
  }
  if (coll === 'team') return canAction(ctx, 'teamManage') ? null : 'team';
  if (coll === 'history') {
    if (canAction(ctx, 'taskManage')) return null;
    if (!next || prev) return 'history';
    return hasTaskView(ctx) && ctx.member && Number(next.memberId) === Number(ctx.member.id) ? null : 'history';
  }
  if (coll === 'tasks') return checkTask(ctx, prev, next);
  if (coll === 'single:offices') return canAction(ctx, 'branchManage') ? null : 'offices';
  if (coll === 'single:specialties') return canAction(ctx, 'teamManage') ? null : 'specialties';
  if (coll === 'single:rolesSeeded') return null;
  return 'forbidden';
}

function checkTask(ctx, prev, next) {
  if (prev && !allowedTask(ctx, prev)) return 'task_scope';
  if (canAction(ctx, 'taskManage')) {
    if (next && !allowedTask(ctx, next)) return 'task_scope';
    if (next && ctx.profile.scope === 'branch' && (next.office || MAIN) !== ctx.profile.office) return 'task_scope';
    return null;
  }
  // Without taskManage: no create, no delete, only progress + collaboration on an existing task.
  if (!prev || !next) return 'task_manage';
  const me = ctx.member;
  if (!me) return 'task_manage';
  const keys = new Set([...Object.keys(prev), ...Object.keys(next)]);
  for (const k of keys) {
    if (sameJson(prev[k], next[k])) continue;
    if (k === 'status') {
      const mine = prev.member === me.name;
      const i = STAGES.indexOf(prev.status), j = STAGES.indexOf(next.status);
      if (!canAction(ctx, 'taskProgress') || !mine || j !== i + 1) return 'task_status';
      continue;
    }
    if (k === 'blocked') {
      if (!(next.blocked === false && next.status === 'done')) return 'task_field';
      continue;
    }
    if (k === 'comments') {
      if (!canAction(ctx, 'collaborate')) return 'collaborate';
      const a = Array.isArray(prev.comments) ? prev.comments : [];
      const b = Array.isArray(next.comments) ? next.comments : [];
      if (b.length < a.length || !a.every((c, i) => sameJson(c, b[i]))) return 'comments';
      if (!b.slice(a.length).every((c) => Number(c.authorId) === Number(me.id) && typeof c.text === 'string' && c.text.length <= 2000)) return 'comments';
      continue;
    }
    if (k === 'files') {
      if (!canAction(ctx, 'collaborate')) return 'collaborate';
      const a = Array.isArray(prev.files) ? prev.files : [];
      const b = Array.isArray(next.files) ? next.files : [];
      const key = (f) => JSON.stringify(f);
      const bs = new Set(b.map(key)), as = new Set(a.map(key));
      if (!a.filter((f) => !bs.has(key(f))).every((f) => Number(f.authorId) === Number(me.id))) return 'files';
      if (!b.filter((f) => !as.has(key(f))).every((f) => Number(f.authorId) === Number(me.id))) return 'files';
      continue;
    }
    return 'task_field';
  }
  return null;
}
