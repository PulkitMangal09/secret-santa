// Helpers shared by the exchange endpoints.
import { HttpError, redis, siteUrl, emailHtml, escHtml } from './_lib.js';

export async function loadEvent(id) {
  if (!/^[A-Za-z0-9_-]{8,32}$/.test(String(id || ''))) throw new HttpError(404, 'This exchange doesn’t exist.');
  const raw = await redis('GET', 'ev:' + id);
  if (!raw) throw new HttpError(404, 'This exchange doesn’t exist or has been deleted.');
  return JSON.parse(raw);
}

export function inviteMessage(ev, person, id, organizer) {
  const link = `${siteUrl()}/#e-${id}`;
  const facts = [ev.budget && `Budget: ${escHtml(ev.budget)}`, ev.date && `Exchange: ${escHtml(ev.date)}`].filter(Boolean).join(' &middot; ');
  return {
    to: person.email,
    subject: `You're in ${ev.name}! Unwrap your Secret Santa match`,
    text: `Hi ${person.name}! ${organizer} added you to the Secret Santa "${ev.name}". Open ${link} and sign in with this email address to unwrap the name you're buying for.${ev.budget ? ' Budget: ' + ev.budget + '.' : ''}${ev.date ? ' Exchange: ' + ev.date + '.' : ''}`,
    html: emailHtml(`Hi ${person.name}, your match is wrapped!`, [
      `${escHtml(organizer)} added you to <b>${escHtml(ev.name)}</b>. Your match is waiting inside a present. Nobody else can see it, not even the organiser.`,
      facts,
      'Sign in with this email address to unwrap it.',
    ].filter(Boolean), { href: link, text: 'Unwrap my match' }),
  };
}
