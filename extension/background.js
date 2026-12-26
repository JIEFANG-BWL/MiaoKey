import { LOCK_ALARM, checkAlarm, endLogin, renewLogin, saveDraft } from './lib/session.js';

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === LOCK_ALARM) void checkAlarm();
});

// Finish pending edits even if the popup closes. Only the extension's own
// popup can send drafts. The worker seals them before writing to memory.
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return;
  if (!message?.id) return;
  let update;
  switch (message.type) {
    case 'lock': update = endLogin(message.id).then(() => true); break;
    case 'touch': update = renewLogin(message.id, message.timestamp); break;
    case 'draft':
      update = saveDraft(message.id, message.vaultIV, message.state, message.capturedAt);
      break;
    default: return;
  }
  update.then(respond, () => respond(false));
  return true;
});
