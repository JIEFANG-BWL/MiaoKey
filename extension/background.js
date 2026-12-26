import { LOCK_ALARM, checkAlarm, endLogin, renewLogin } from './lib/session.js';

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === LOCK_ALARM) void checkAlarm();
});

// Complete the last click (e.g. copy or manual lock) even if the user closes
// the popup immediately afterwards. Messages never contain passwords or keys.
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return;
  if (!message?.id || !['lock', 'touch'].includes(message.type)) return;
  const update = message.type === 'lock'
    ? endLogin(message.id).then(() => true)
    : renewLogin(message.id, message.timestamp);
  update.then(respond, () => respond(false));
  return true;
});
