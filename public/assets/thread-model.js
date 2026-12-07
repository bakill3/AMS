// The message model of a conversation thread: which payloads are control messages, how
// edits, deletions, reactions, pins and votes apply to their targets, reply threads, and
// disappearing-message timers. No DOM and no network, so it is tested directly
// (tests/js/thread-model.test.mjs).
import { isCover as isCoverTraffic } from './cover.js';

/** A thread's empty state, before any history is loaded. */
export const newThread = () => ({ messages: [], pending: [], ids: new Set(), byPid: new Map(), orphans: new Map(), held: new Map(), pins: new Map(), loaded: false, hasMore: false, loading: false });

export const REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🔥'];
export const isControl = (p) => !!(p && (p.react || p.edit || p.del || p.pin || p.vote || p.docop));
// Call signalling (offers, answers, joins) is stored like any message but never shown;
// only the ring that starts a call appears in the thread.
export const isSignal = (p) => !!(p?.call && p.call.op !== 'ring');
export const isHidden = (p) => isCoverTraffic(p) || isSignal(p);
export const controlTarget = (p) => p.react?.to ?? p.edit?.of ?? p.del?.of ?? p.pin?.of ?? p.vote?.of ?? p.docop?.of ?? null;
// A shared document: a message with {doc: {title}}; edits are {docop: {of, ops}} control
// messages carrying CRDT operations (see crdt.js), applied by every member's browser.
export function docOf(p) {
  const title = typeof p?.doc?.title === 'string' ? p.doc.title.trim() : '';
  return title ? { title: title.slice(0, 100) } : null;
}

export const MAX_POLL_OPTIONS = 10;

// A poll is valid only with a question and 2 to 10 distinct, non-empty options.
export function pollOf(p) {
  const poll = p?.poll;
  if (!poll || typeof poll.q !== 'string' || !poll.q.trim() || !Array.isArray(poll.options)) return null;
  const options = poll.options.filter((o) => typeof o === 'string' && o.trim()).map((o) => o.slice(0, 100));
  if (options.length < 2 || options.length > MAX_POLL_OPTIONS || new Set(options).size !== options.length) return null;
  return { q: poll.q.slice(0, 300), options, multi: poll.multi === true };
}

/** Apply one control message to its target, or park it until the target arrives. Returns true if it was a control message. */
export function absorb(t, msg, hooks = {}) {
  const p = msg.payload;
  if (!isControl(p)) return false;
  const pid = controlTarget(p);
  if (typeof pid !== 'string') return true;
  const target = t.byPid.get(pid);
  if (!target) {
    if (!t.orphans.has(pid)) t.orphans.set(pid, []);
    t.orphans.get(pid).push(msg);
    return true;
  }
  applyControl(t, pid, target, msg, hooks);
  return true;
}

// A payload names one kind of change; the first kind that is valid for this target applies.
function applyControl(t, pid, target, msg, hooks) {
  const p = msg.payload;
  const same = (target.sender_id ?? target.sender_name) === (msg.sender_id ?? msg.sender_name) && (target.sender_id != null || target.sender_name != null);
  const who = msg.sender_id ?? msg.sender_name ?? '?';
  if (p.react && typeof p.react.emoji === 'string' && REACTIONS.includes(p.react.emoji)) return applyReaction(target, msg, who);
  if (p.edit && same && typeof p.text === 'string' && !target.deleted) return applyEdit(target, msg);
  if (p.del && same) {
    target.deleted = true;
    target.payload = { ...target.payload, text: '', att: [] };
    return;
  }
  if (p.pin) {
    // Any member may pin or unpin; the newest change wins.
    const prev = t.pins.get(pid);
    if (!prev || prev.id < msg.id) t.pins.set(pid, { on: p.pin.on !== false, id: msg.id, by: msg.sender_id ?? msg.sender_name ?? null });
    return;
  }
  if (p.docop && docOf(target.payload) && !target.deleted && Array.isArray(p.docop.ops)) {
    hooks.onDocOp?.(target, p.docop.ops.slice(0, 200), who);
    return;
  }
  if (p.vote && pollOf(target.payload) && Array.isArray(p.vote.choices)) applyVote(target, msg, who);
}

function applyReaction(target, msg, who) {
  const { emoji, on } = msg.payload.react;
  target.reactions ??= new Map();
  const perEmoji = target.reactions.get(emoji) ?? new Map();
  const prev = perEmoji.get(who);
  if (!prev || prev.id < msg.id) perEmoji.set(who, { on: on !== false, id: msg.id });
  target.reactions.set(emoji, perEmoji);
}

function applyEdit(target, msg) {
  if (target.editedId && target.editedId >= msg.id) return;
  target.payload = { ...target.payload, text: msg.payload.text };
  target.editedId = msg.id;
}

// One ballot per sender, newest wins; out-of-range or duplicate choices void it.
function applyVote(target, msg, who) {
  const poll = pollOf(target.payload);
  const choices = msg.payload.vote.choices;
  const valid = choices.every((i) => Number.isInteger(i) && i >= 0 && i < poll.options.length) && new Set(choices).size === choices.length && (poll.multi || choices.length <= 1);
  target.votes ??= new Map();
  const prev = target.votes.get(who);
  if (valid && (!prev || prev.id < msg.id)) target.votes.set(who, { choices, id: msg.id });
}

/** Index a shown message by its payload id and apply anything that was waiting for it. */
export function threadRoot(t, msg) {
  let at = msg;
  for (let i = 0; i < 64; i++) {
    const up = at.payload?.reply?.id;
    const parent = typeof up === 'string' ? t.byPid.get(up) : null;
    if (!parent || parent === at) return at;
    at = parent;
  }
  return at;
}

/** Messages in the thread rooted at `root`, oldest first, the root included. */
export function threadOf(t, root) {
  return t.messages.filter((m) => !m.control && !m.deleted && (m === root || (m.payload?.reply && threadRoot(t, m) === root)));
}

export function indexMessage(t, msg, hooks = {}) {
  const pid = msg.payload?.id;
  if (typeof pid !== 'string') return;
  t.byPid.set(pid, msg);
  for (const ctl of t.orphans.get(pid) ?? []) absorb(t, ctl, hooks);
  t.orphans.delete(pid);
}

export const TIMER_OPTIONS = [[0, 'Off'], [30, '30 seconds'], [300, '5 minutes'], [3600, '1 hour'], [86400, '1 day'], [604800, '1 week']];
export const timerLabel = (s) => TIMER_OPTIONS.find(([v]) => v === s)?.[1] ?? `${s} s`;
export const expired = (p) => typeof p?.expires === 'number' && p.expires <= Date.now();
export const timeLeft = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s < 60 ? `${s}s` : s < 3600 ? `${Math.round(s / 60)}m` : s < 86400 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`; };

/** Whether the text @-mentions `username` as a whole handle. */
export const mentions = (p, username) => typeof p?.text === 'string' && new RegExp(`(^|[^a-z0-9_])@${username}(?![a-z0-9_])`, 'i').test(p.text);

/** Reactions that are currently on, per emoji, and whether `myId` is among them. */
export const reactionCounts = (m, myId) => [...(m.reactions ?? [])].map(([emoji, per]) => {
  const who = [...per].filter(([, v]) => v.on).map(([w]) => w);
  return { emoji, count: who.length, mine: who.includes(myId) };
}).filter((r) => r.count > 0);
