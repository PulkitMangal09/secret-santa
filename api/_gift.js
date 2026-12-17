// The "gift ready" chain: a Santa tells their giftee the gift is wrapped (without saying who they
// are), and the giftee can thank them or pass the news on to their own giftee.
import { HttpError, store, ek, unseal, mail, siteUrl, emailHtml, escHtml, pill,
  newGiftToken, giftTokenHash } from './_lib.js';

const fmtDate = (d) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', timeZone: 'UTC' });

// The decrypted match of one participant: { g: giver name, r: receiver name }.
export async function matchOf(ev, email) {
  const sealed = await store.getMatch(ev.id, ek(email));
  if (!sealed) throw new HttpError(404, 'Your match couldn\u2019t be found. Ask your organiser to check the exchange.');
  return JSON.parse(unseal(sealed));
}
export const personNamed = (ev, name) => ev.people.find((p) => p.name === name);

function readyMessage(ev, to, token) {
  const link = `${siteUrl()}/gift.html#${token}`;
  const when = ev.date ? fmtDate(ev.date) : '';
  return {
    to: to.email,
    subject: `Psst, ${to.name}\u2026 your Secret Santa has your gift ready \u2B50`,
    text: [`Hi ${to.name},`, '',
      `Your Secret Santa in "${ev.name}" just let us know: your gift is wrapped${when ? ` and waiting for ${when}` : ' and waiting'}.`,
      'Who\u2019s it from? Not telling.', '', 'See what\u2019s coming:', link].join('\n'),
    html: emailHtml(`Someone\u2019s left something at your door, ${to.name}`, [
      `Your Secret Santa in <b>${escHtml(ev.name)}</b> just let us know: your gift is wrapped${when ? ` and waiting for <b>${escHtml(when)}</b>` : ' and waiting'}.`,
      'Who\u2019s it from? Not telling \u{1F92B}',
      pill('\u{1F381} Wrapped') + (when ? pill('\u{1F4C5} ' + escHtml(when)) : '') + pill('\u{1F92B} Identity: secret'),
    ], { href: link, text: '\u{1F381}  See what\u2019s coming' }, 'Replies to this email aren\u2019t delivered.'),
  };
}

// A nudge from the site to a Santa who hasn't marked their gift ready. No sender name, no reply-to.
export function reminderMessage(ev, to) {
  const link = `${siteUrl()}/#e-${ev.id}`;
  const when = ev.date ? fmtDate(ev.date) : '';
  return {
    to: to.email,
    subject: `\u{1F384} ${to.name}, is your Secret Santa gift wrapped yet?`,
    text: [`Hi ${to.name},`, '',
      `A little reminder from the North Pole: the Secret Santa "${ev.name}" is ${when ? `on ${when}` : 'coming up soon'}.`, '',
      'New this year: once your gift is wrapped, open your match page and tap "It\u2019s ready, tell [your giftee]". We\u2019ll quietly tell your giftee that their present is on its way, without ever saying it\u2019s from you.', '',
      'Your match page:', link].join('\n'),
    html: emailHtml(`Ho ho ho, ${to.name}! Is your gift wrapped? \u{1F381}`, [
      `A little reminder from the North Pole: <b>${escHtml(ev.name)}</b> is ${when ? `on <b>${escHtml(when)}</b>` : 'coming up soon'}.`,
      '<b>New this year:</b> once your gift is wrapped, open your match page and tap <b>\u201CIt\u2019s ready, tell \u2026\u201D</b> under your giftee\u2019s name. We\u2019ll quietly tell your giftee that their present is on its way, without ever saying it\u2019s from you.',
      pill('\u{1F381} Wrap it') + pill('\u2B50 Tap \u201CIt\u2019s ready\u201D') + pill('\u{1F92B} Stay secret'),
    ], { href: link, text: '\u{1F381}  Open my match page' }, 'Replies to this email aren\u2019t delivered.'),
  };
}

function thanksMessage(ev, santa, fromName, note) {
  const link = `${siteUrl()}/#e-${ev.id}`;
  return {
    to: santa.email,
    subject: `\u{1F48C} ${fromName} says thank you, Santa!`,
    text: [`Hi ${santa.name},`, '', `${fromName} got your "gift ready" note and sent a thank-you${note ? ':' : '.'}`,
      ...(note ? ['', `"${note}"`] : []), '', `Your Secret Santa page: ${link}`].join('\n'),
    html: emailHtml(`Your note reached ${fromName}, ${santa.name} \u{1F385}`, [
      `${escHtml(fromName)} watched Santa leave your gift at the door, and sent ${note ? 'this back to you:' : 'you a thank-you.'}`,
      note && `<span style="display:block;margin:4px 0 6px;padding:14px 18px;border-left:4px solid #c8233c;background:#fff3f3;border-radius:0 12px 12px 0;font-size:18px;font-style:italic;color:#5a1020">\u201C${escHtml(note)}\u201D</span>`,
      ev.date ? pill('\u{1F4C5} Exchange: ' + escHtml(fmtDate(ev.date))) + pill('\u{1F92B} Still secret') : pill('\u{1F92B} Still secret'),
    ].filter(Boolean), { href: link, text: '\u{1F384}  Open my Secret Santa page' }, 'Replies to this email aren\u2019t delivered.'),
  };
}

// Mark this Santa's gift ready and email their giftee. Returns false if it was already sent.
export async function sendReady(ev, santaEmail) {
  const { r } = await matchOf(ev, santaEmail);
  const giftee = personNamed(ev, r);
  if (!giftee) throw new HttpError(404, 'Your giftee couldn\u2019t be found. Ask your organiser to check the exchange.');
  const token = newGiftToken();
  if (!(await store.markReady(ev.id, ek(santaEmail), giftTokenHash(token)))) return false;
  try { await mail.send([readyMessage(ev, giftee, token)]); }
  catch (e) {
    console.error(e);
    await store.unmarkReady(ev.id, ek(santaEmail));
    throw new HttpError(502, 'We couldn\u2019t send the email just now. Try again in a minute.');
  }
  return true;
}

// Record the giftee's thank-you and email their Santa. Returns false if already thanked.
export async function sendThanks(ev, tokenHash, santaName, fromName, note) {
  const santa = personNamed(ev, santaName);
  if (!santa) throw new HttpError(404, 'Your Santa couldn\u2019t be found.');
  if (!(await store.setThanked(tokenHash, true))) return false;
  try { await mail.send([thanksMessage(ev, santa, fromName, note)]); }
  catch (e) {
    console.error(e);
    await store.setThanked(tokenHash, false);
    throw new HttpError(502, 'We couldn\u2019t send your thank-you just now. Try again in a minute.');
  }
  return true;
}
