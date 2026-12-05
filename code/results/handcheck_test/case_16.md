# Case 16: Flask-AppBuilder_a5989d14 (drea) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2021-29621
- CWE: CWE-203
- Fixed file: flask_appbuilder/security/manager.py
- Fixed function(s): auth_user_db
- Commit: https://github.com/dpgaspar/Flask-AppBuilder/commit/780bd0e8fbf2d36ada52edb769477e0a4edae580

The fix (vulnerable -> patched):
```diff
--- flask_appbuilder/security/manager.py (vulnerable)
+++ flask_appbuilder/security/manager.py (patched)
@@ -13,6 +13,12 @@
         if user is None:
             user = self.find_user(email=username)
         if user is None or (not user.is_active):
+            # Balance failure and success
+            check_password_hash(
+                "pbkdf2:sha256:150000$Z3t6fmj2$22da622d94a1f8118"
+                "c0976a03d2f18f680bfff877c9a965db9eedc51bc0be87c",
+                "password",
+            )
             log.info(LOGMSG_WAR_SEC_LOGIN_FAILED.format(username))
             return None
         elif check_password_hash(user.password, password):
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-203; function: auth_user_db

Based on my comprehensive analysis of the `auth_user_db` function and the Flask-AppBuilder codebase, I have identified a concrete, exploitable vulnerability. Let me provide my final security assessment.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-203: Information Exposure Through Timing Discrepancy</type>
  <location>flask_appbuilder/security/manager.py, auth_user_db() function</location>
  <root_cause>The authentication flow has different code paths for non-existent users vs existing users with wrong passwords, creating observable timing differences that allow user enumeration attacks.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker submits username/password via web form (POST /login/) or API (POST /api/v1/security/login)</source>
  <propagation>
    1. Input passes through form/API validation with minimal restrictions
    2. auth_user_db() is called with attacker-controlled username
    3. User lookup fails → early return at line 835-837 (fast path)
    4. OR user exists but password wrong → proceeds to check_password_hash() and update_user_auth_stat() (slow path)
    5. Observable timing difference reveals whether username exists
  </propagation>
  <sink>The conditional logic at lines 835-837 returns early for non-existent/inactive users before password verification</sink>
</trigger_path>

<evidence>
The vulnerable code in flask_appbuilder/security/manager.py:

```python
def auth_user_db(self, username, password):
    # ... lines omitted ...
    if user is None or (not user.is_active):
        log.info(LOGMSG_WAR_SEC_LOGIN_FAILED.format(username))  # Line 836
        return None  # Line 837 - EARLY RETURN FOR NON-EXISTENT/USERS
    elif check_password_hash(user.password, password):  # Line 838
        self.update_user_auth_stat(user, True)  # Line 839
        return user
    else:
        self.update_user_auth_stat(user, False)  # Line 842
        log.info(LOGMSG_WAR_SEC_LOGIN_FAILED.format(username))
        return None
```

The security issue exists because:
1. When a user doesn't exist (line 837), the function returns immediately without calling check_password_hash() or update_user_auth_stat()
2. When a user exists but password is wrong (lines 838-844), the function performs expensive hash comparison and database update operations
3. This creates measurable timing differences that attackers can exploit to enumerate valid usernames
4. The logging at lines 836 and 843 also confirms user existence through log entries

Even though check_password_hash() from werkzeug should be constant-time, the overall authentication flow timing differs significantly between the two cases due to the early return. An attacker can:
- Send authentication requests with various usernames
- Measure response times
- Identify which usernames exist (slower responses) vs don't exist (faster responses)
- Build a list of valid usernames for targeted attacks

This violates the security principle that authentication systems should provide identical response times and behaviors for both valid and invalid credentials to prevent user enumeration.
</evidence>
```

**Complete Analysis Summary:**

Through my investigation of the codebase, I found that the `auth_user_db` function has a classic timing attack vulnerability (CWE-203). The issue stems from the different execution paths:

1. **For non-existent users**: Immediate return after user lookup failure
2. **For existing users with wrong passwords**: Password hash comparison + database statistics update

While the `check_password_hash` function from Werkzeug may implement constant-time comparison, the overall function timing differs due to:
- The early return at line 837
- The database update operation in `update_user_auth_stat`
- Potential differences in `find_user` query execution times

This vulnerability allows attackers to enumerate valid usernames by measuring response time differences, which violates OWASP authentication best practices and enables more efficient targeted attacks.

The vulnerability is **exploitable** because:
1. Attackers can send authentication requests through both web UI and API endpoints
2. No rate limiting exists to prevent repeated attempts
3. Timing differences are measurable over network
4. The pattern is consistent and predictable

While the code uses secure password hashing and ORM queries to prevent SQL injection, the fundamental authentication flow design contains this timing side-channel vulnerability.

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.