# الخادم الخلفي لمتصفح قوقل (تحقق حقيقي بالبريد و SMS)

مشروع Node.js + Express جاهز للتشغيل المحلي أو الرفع على استضافة (مثل Render أو Railway أو VPS) لتوفير:
- إنشاء حساب وتسجيل دخول بكلمات مرور مشفّرة (`scrypt`).
- إرسال رمز تحقق (OTP) حقيقي عبر **البريد الإلكتروني (SMTP / Gmail / SendGrid / Brevo)**.
- إرسال رمز تحقق (OTP) حقيقي عبر **رسائل SMS (Twilio)**.
- حماية الجلسات عبر ملفات تعريف ارتباط آمنة (`HttpOnly Cookie`).

## خطوات التشغيل

1. تأكد من تثبيت **Node.js 18+** على جهازك.
2. فك الضغط عن الملف وافتح الطرفية داخل المجلد:
   ```bash
   cd google-browser-backend
   npm install
   ```
3. انسخ ملف `.env.example` إلى ملف جديد باسم `.env`:
   ```bash
   cp .env.example .env
   ```
4. أضف مفاتيح الخدمة التي تريد استخدامها داخل `.env`:
   - **للبريد الإلكتروني:** `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`.
   - **لرسائل SMS:** `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`.
   - للتجربة بدون مفاتيح، اترك `DEV_MODE=true` وسيظهر رمز التحقق مباشرة في طرفية الخادم (Console).
5. شغّل الخادم:
   ```bash
   npm start
   ```
6. افتح المتصفح على: `http://localhost:3000`
