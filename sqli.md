# SQL Injection

> Status: in progress. Covered so far: basics, WHERE clause, login bypass
> (PortSwigger labs + OWASP Juice Shop), UNION attacks, database
> fingerprinting and enumeration (Oracle, MySQL, Microsoft, PostgreSQL),
> source-level root cause of Juice Shop's login, grading an AI reviewer on it,
> and blind SQLi with conditional responses.

## 1. What is it?
SQL injection is when an attacker slips their own SQL into a query the website
sends to its database. Because the input is pasted into the query as text, the
database runs it as code, giving the attacker data and privileges they were
never meant to have.

## 2. How to find it
- Look for inputs that probably end up in a query: filters, search boxes, IDs,
  login forms, and also cookies and headers.
- First test: add a single quote (`'`) and watch for errors or a broken page.
- Confirm with two conditions: `' OR 1=1--` vs `' OR 1=2--`. Different
  responses mean my input is being evaluated as SQL.
- Work in Burp Repeater and change one thing at a time.

## 3. Variants I practiced
| Type | How I detect it | Lab notes |
|---|---|---|
| WHERE clause, hidden data | More rows appear than the UI should show | `category=Gifts'+OR+1=1--` makes the condition true for every row and comments out `AND released = 1`, so unreleased products show up |
| Login bypass | Logged in without a password | Username `administrator'--` turns the query into `SELECT * FROM users WHERE username = 'administrator'--' AND password = '...'`, so the password check is never evaluated |
| Login bypass on a real-looking app (OWASP Juice Shop) | Logged in as `admin@juice-sh.op` without knowing any username | Email `' OR 1=1--` makes the condition true for every user, so the query returns the whole table. The login code takes the first row, which is the admin account. The response included an auth token that worked on API endpoints that had returned 401 before. To target a specific user instead, I found their email in a product review and used `<email>'--` |
| UNION attack | Data from another table shown in the product list | On the `category` parameter: `' UNION SELECT NULL,NULL,NULL--` found 3 columns (no more internal server error). Then `' UNION SELECT 1,'A',1--` showed which column accepts text. Finally selected the data the lab asked for into that text column |
| UNION: column count | The error disappears at the right count | Added `NULL`s one at a time (`UNION SELECT NULL,NULL,NULL--`). Every wrong count returned 500 Internal Server Error, because both queries in a UNION must return the same number of columns. Here it was 3 |
| UNION: text column | The marker shows up on the page | Replaced one `NULL` at a time with a string. Columns that don't accept text throw an error, so the one that renders the string is where extracted data can be displayed |
| UNION: data from other tables | Usernames and passwords listed as products | Both columns accepted text, so I selected `username` and `password` from `users` into them, then logged in as `administrator` with the leaked password |
| UNION: multiple values in one column | `username~password` pairs in a single field | Only one column accepted text and the other was a number, so a string couldn't go there. I concatenated both values into the text column with a `~` separator to tell them apart |
| DB type and version | Version banner shown on the page | Found the column count and text column first, then selected the version into it: `@@version` on MySQL/Microsoft, `banner FROM v$version` on Oracle. Oracle also needs a `FROM` in every `SELECT` (`FROM dual` while counting columns) |
| Listing DB contents (non-Oracle) | Table and column names, then credentials | `information_schema.tables` to find the users table, `information_schema.columns` to find its columns, then selected the credentials. Table and column names had random suffixes, so they had to be discovered, not guessed |
| Listing DB contents (Oracle) | Same, with Oracle's catalog | Oracle has no `information_schema`: used `all_tables` and `all_tab_columns` instead. Oracle stores names in upper case, so filters must match that |
| Blind, conditional responses | A "Welcome back" message appears only when my injected condition is true | Nothing from the query is shown, so I asked yes/no questions through the `TrackingId` cookie. First confirmed the true/false difference in Repeater, then found the password length by asking "is it longer than N?" (true at 19, false at 20). Then Burp Intruder, Cluster bomb with two positions (character position 1–20, character a–z0–9) = 720 requests, using Grep - Match on "Welcome back" to pick the hits. Community edition throttles Intruder, so the next step is my own script |

## 4. Payloads I used
- `'+OR+1=1--` (the `+` is a URL-encoded space)
- `administrator'--`
- `' OR 1=1--` (Juice Shop email field, sent in a JSON body)
- `<email>'--` (log in as a specific Juice Shop user)
- `' UNION SELECT NULL,NULL,NULL--` (find the column count)
- `' UNION SELECT 1,'A',1--` (find which column accepts text)
- `' UNION SELECT NULL FROM dual--` (Oracle: every `SELECT` needs a `FROM`)
- `' UNION SELECT @@version,NULL#` (MySQL/Microsoft version)
- `' UNION SELECT banner,NULL FROM v$version--` (Oracle version)
- `' UNION SELECT table_name,NULL FROM information_schema.tables--` (list tables)
- `' UNION SELECT NULL,username||'~'||password FROM users--` (two values in one text column)

## 5. How I'd prevent it as a developer
**Parameterized queries are the fix.** The query structure and the data are
sent separately, so input can never become code.

Vulnerable (C#):
```csharp
var cmd = new SqlCommand(
    "SELECT * FROM users WHERE username = '" + username + "'", conn);
```
Fixed:
```csharp
var cmd = new SqlCommand(
    "SELECT * FROM users WHERE username = @username", conn);
cmd.Parameters.AddWithValue("@username", username);
```

What helps, and what doesn't:
- **ORMs** (Entity Framework, Hibernate, Sequelize) parameterize by default.
  But raw-SQL escape hatches are still dangerous: in EF Core,
  `FromSqlRaw("... WHERE name = '" + name + "'")` is injectable, while
  `FromSqlInterpolated($"... WHERE name = {name}")` is parameterized.
- **Client-side validation** improves UX but is not a security control. In
  these labs I sent whatever I wanted straight from Burp, skipping the browser.
- **Blacklists and escaping** are weak on their own: attackers bypass them
  with encodings, case changes and comments, and they break legitimate input
  like `O'Brien`. Use an allow-list only where parameters can't be used
  (table/column names, `ORDER BY`).
- **Least privilege:** the app's DB user should only have the rights it needs,
  so a successful injection can't drop tables or read everything.
- **Generic error messages:** column-count errors and `ORA-` codes helped me
  map the query. Log the details, show the user a generic error.
- **Hash passwords** (bcrypt/Argon2): in these labs passwords were stored in
  plain text, so dumping the table meant instant admin access. With hashes, a
  successful injection still wouldn't hand over working passwords.

## 6. Checking an AI reviewer
**Target:** OWASP Juice Shop's `routes/login.ts` and `lib/insecurity.ts`, the
code behind the login bypass I had already exploited by hand. With the answer
already known, I gave the same code to an LLM and graded every claim it made
against the source.

| AI claim | Verdict | How I checked |
|---|---|---|
| SQLi at `login.ts:34`: the email is pasted into the query with a template literal | True | Read the line; it matches my exploit. The password can't be used because it's hashed to hex before it reaches the query |
| Fix: `findOne({ where })` or `replacements` | Correct but incomplete, and partly inaccurate | It stops the SQLi, but kept the weak password hash. It also said `replacements` send the value separately from the query; per the Sequelize docs that's `bind`, while `replacements` are escaped and inlined by the library |
| `security.hash` is MD5 | True, but first stated from memory | Opened `insecurity.ts:41`: unsalted MD5 |
| No rate limiting on login | True, but stated without evidence | `server.ts`: `/rest/user/login` has none, `/rest/user/reset-password` does |
| RSA private key in source (`insecurity.ts:21`) | True, and the most severe finding | JWTs are signed with it (RS256), so anyone can forge a valid token for any user, admin included, without touching the login |

**What it missed:** 2FA. For a user with TOTP enabled, the login returns
`totp_token_required` instead of a session. SQL injection skips the password
check, not the second factor.

**Takeaways:**
- I don't accept a claim until I've seen it in the code. What the model read
  from the file is evidence; what it remembers is a lead to verify.
- "There is no protection" is a claim too, and needs the same proof.
- A correct fix is not always a sufficient one.

## 7. References
- PortSwigger Web Security Academy: SQL injection
- OWASP SQL Injection Prevention Cheat Sheet
- PortSwigger SQL injection cheat sheet
- OWASP Juice Shop source: `routes/login.ts`, `lib/insecurity.ts`
- Sequelize docs: Raw Queries (replacements vs bind parameters)
