# Case 18: openmptcprouter-vps-admin_8d5ac5ae (verified) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2021-31245
- CWE: CWE-287
- Fixed file: omr-admin.py
- Fixed function(s): verify_password
- Commit: https://github.com/Ysurac/openmptcprouter-vps-admin/commit/a01cbc8c3d3b8bb7720bf3ff234671b4c0e1859c

The fix (vulnerable -> patched):
```diff
--- omr-admin.py (vulnerable)
+++ omr-admin.py (patched)
@@ -1,5 +1,5 @@
 def verify_password(plain_password, user_password):
-    if plain_password == user_password:
+    if secrets.compare_digest(plain_password,user_password):
         LOG.debug("password true")
         return True
     return False
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-256; function: json

Based on my thorough analysis, I can make a definitive security judgment. The code is **VULNERABLE** due to plaintext password storage and comparison.

Here's my complete assessment:

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-256: Plaintext Storage of a Password and CWE-259: Use of Hard-coded Password</type>
  <location>omr-admin.py lines 778-782 (verify_password function) and omr-admin-config.json (password storage)</location>
  <root_cause>The verify_password function compares passwords in plaintext using equality operator (==) and passwords are stored in plaintext in the configuration file. Despite importing CryptContext from passlib for password hashing, the implementation uses plaintext comparison instead of secure password verification.</root_cause>
</vulnerability>

<trigger_path>
  <source>User input via API endpoints (/token or /login_basic) providing username and password credentials</source>
  <propagation>1. FastAPI extracts credentials from request → 2. authenticate_user function receives username and password → 3. get_user retrieves user record from JSON config containing plaintext password → 4. verify_password is called with user-provided password and stored plaintext password</propagation>
  <sink>Plaintext equality comparison in verify_password function: if plain_password == user_password:</sink>
</trigger_path>

<evidence>
The vulnerable code in omr-admin.py lines 778-782:
```python
def verify_password(plain_password, user_password):
    if plain_password == user_password:
        LOG.debug("password true")
        return True
    return False
```

Related insecure functions:
1. get_password_hash function (lines 784-785) is a no-op:
```python
def get_password_hash(password):
    return password
```

2. Passwords stored in plaintext in /etc/openmptcprouter-vps-admin/omr-admin-config.json:
```json
"user_password": "MySecretKey"
```

The existing security measures are insufficient because:
1. CryptContext is imported but not used for password verification
2. No password hashing is implemented anywhere in the codebase
3. Passwords are stored in plaintext configuration files
4. The comparison uses plaintext equality check instead of timing-safe comparison

This vulnerability allows:
- Password disclosure if configuration file is accessed
- Password theft through memory inspection
- Credential harvesting if logs are exposed
- Complete bypass of authentication security
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.