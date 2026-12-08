// Google Apps Script - mail relay for NSE Scanner OTP mails.
// Put the same secret in KEY below and in GAS_MAIL_KEY (Render / settings.env).
const KEY = "CHANGE-THIS-TO-A-LONG-SECRET";
function doPost(e) {
  try {
    const d = JSON.parse(e.postData.contents);
    if (d.key !== KEY) return out({ ok: false, error: "bad key" });
    MailApp.sendEmail({ to: d.to, subject: d.subject, body: d.body, name: "NSE Scanner" });
    return out({ ok: true });
  } catch (err) { return out({ ok: false, error: String(err) }); }
}
function out(o) { return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON); }
