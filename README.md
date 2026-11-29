# Examora: Smart Online Quiz and Examination Portal

A self-contained, free-to-run academic project prototype for teachers and students. It uses browser local storage as its database, so no installation, paid API, or internet connection is needed for the demo.

## Production-style features included

- Teacher dashboard with active exam, question, student, and performance statistics
- Examination creation with subject, date, duration, question count, and instructions
- Reusable MCQ question bank with subject, difficulty, marks, options, correct answer, search, delete, CSV import, and CSV export controls
- Timed, shuffled student examination experience with progress bar, automatic score evaluation, review flags, question navigator, and early-submit confirmation
- Auto-save and recovery of an in-progress exam after browser refresh
- Advanced integrity-monitoring demonstration: explicit consent flow, optional local-only webcam preview, fullscreen attempt, focus-change detection, restricted-shortcut detection, timestamped audit trail, integrity score, and review threshold
- Teacher/student workspace switcher and a persistent dark theme
- Leaderboard, basic topic analytics, and downloadable CSV report
- Responsive interface for desktop and mobile

## Run it

Open `index.html` directly in a current web browser, or serve it from the project folder:

```powershell
cd D:\FinalYearProject\quiz-portal
node server.js
```

Then open `http://localhost:8080`.

## Deploy online

The project is deployment-ready for any Node.js host. Set the start command to `npm start` and use Node.js 20 or newer. Do not commit `data/examora-db.json`; it contains local user accounts and password hashes. For a real online deployment, use a persistent database rather than the local JSON file, because many free hosts reset local files after redeployment.

## Accounts and roles

- **Students** and **teachers** create their own accounts with name, email address, and a password of at least eight characters.
- **Administrators** cannot be self-registered. On a new deployment, set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` in the hosting provider's environment variables before the first start. These values are used once to seed the first administrator and are never stored in the source code.
- Passwords are salted and hashed server-side using Node's `scrypt`. The server stores user records and active sessions in `quiz-portal/data/examora-db.json`, which is created automatically on first run.
- The browser remembers an authenticated session, while the server validates that session before restoring access.

## Demo flow

1. Open **Question Bank** to add MCQs.
2. Open **Examinations** and create an assessment (it starts as a draft).
3. Use an existing Live examination, such as *Data Structures Midterm*, to demonstrate the timed student exam.
4. Open **Results & Analytics** and download the leaderboard CSV.

## Important project note

This is deliberately a browser-only demonstrator, so all data lives in the browser's `localStorage`. It is ideal for a free offline presentation and is not secure enough for a real high-stakes examination; users could inspect browser data. The optional camera preview is never uploaded or recorded. In your viva, describe the secure production architecture below.

## Production extension plan

For deployment beyond a local academic demo, use HTTPS and replace the JSON file with a database such as PostgreSQL or MongoDB. Add administrator-controlled password resets, email verification, rate limiting, CSRF protection, secure cookies, question assignment to exams, secure server-side time validation, file storage, audit trails, and PDF generation. All suggested components have free/open-source or free-tier options.
