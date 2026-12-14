// Helpers shared by the exchange endpoints.
import { HttpError, store, siteUrl, emailHtml, escHtml, pill } from './_lib.js';

export async function loadEvent(id) {
  if (!/^[A-Za-z0-9_-]{8,32}$/.test(String(id || ''))) throw new HttpError(404, 'This exchange doesn’t exist.');
  const ev = await store.getEvent(id);
  if (!ev) throw new HttpError(404, 'This exchange doesn\u2019t exist or has been deleted.');
  return ev;
}

export function inviteMessage(ev, person, id, organizer, people = ev.people || []) {
  const link = `${siteUrl()}/#e-${id}`;
  const orgName = people.find((p) => p.email === organizer)?.name;
  const who = orgName || organizer;
  const facts = [ev.budget && `Budget: ${ev.budget}`, ev.date && `Exchange day: ${new Date(ev.date + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' })}`].filter(Boolean);
  return {
    to: person.email,
    fromName: orgName,
    replyTo: organizer,
    subject: `${who} added you to ${ev.name} (Secret Santa)`,
    text: [`Hi ${person.name},`, '',
      `${who} added you to the Secret Santa "${ev.name}". Your match is ready, and only you can see it.`,
      ...(facts.length ? ['', ...facts] : []), '',
      `Open this link and sign in with this email address to see who you're buying for:`, link, '',
      `Questions? Just reply to this email to reach ${who}.`].join('\n'),
    html: emailHtml(`Hi ${person.name}! \u{1F385}`, [
      `<b>${escHtml(who)}</b> added you to the Secret Santa <b>${escHtml(ev.name)}</b>. Your match is wrapped and waiting under the tree \u{1F384}`,
      `Only you can unwrap it. Not even ${escHtml(orgName || 'the organiser')} knows who you got.`,
      facts.length && facts.map((f, i) => pill((i === 0 && ev.budget ? '\u{1F381} ' : '\u{1F4C5} ') + escHtml(f))).join(''),
      'Sign in with this email address, then tap the present.',
    ].filter(Boolean), { href: link, text: '\u{1F381}  Unwrap my match' }, `Questions? Just reply to this email to reach ${escHtml(who)}.`),
  };
}
