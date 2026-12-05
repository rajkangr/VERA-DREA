# Case 04: horilla_439a5d03 (drea) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2025-47789
- CWE: CWE-601
- Fixed file: base/views.py
- Fixed function(s): login_user
- Commit: https://github.com/horilla-opensource/horilla/commit/1c72404df6888bb23af73c767fdaee5e6679ebd6

The fix (vulnerable -> patched):
```diff
--- base/views.py (vulnerable)
+++ base/views.py (patched)
@@ -39,6 +39,12 @@
         login(request, user)
         messages.success(request, _("Login successful."))
 
+        # Ensure `next_url` is a safe local URL
+        if not url_has_allowed_host_and_scheme(
+            next_url, allowed_hosts={request.get_host()}
+        ):
+            next_url = "/dashboard"
+
         if params:
             next_url += f"?{params}"
         return redirect(next_url)
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-601; function: login_user

Based on my thorough analysis of the codebase and the specific `login_user` function, I can now provide a definitive security assessment.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-601: URL Redirection to Untrusted Site ('Open Redirect')</type>
  <location>/base/views.py in login_user function, lines 564 and 601</location>
  <root_cause>The login_user function accepts a user-controlled 'next' URL parameter and redirects to it without validation, allowing attackers to redirect authenticated users to arbitrary external sites.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled 'next' parameter in GET request: /login/?next=http://evil.com</source>
  <propagation>
    1. User submits login form with username/password via POST
    2. Line 564: next_url = request.GET.get("next", "/") - extracts attacker-controlled URL
    3. Lines 565-567: Query parameters processed, 'next' removed, others encoded
    4. Lines 598-600: Additional query parameters appended to next_url if present
    5. Line 601: return redirect(next_url) - redirects to attacker-controlled URL
  </propagation>
  <sink>redirect(next_url) - Django's redirect function without URL validation</sink>
</trigger_path>

<evidence>
  Vulnerable code from /base/views.py:

  Line 564: next_url = request.GET.get("next", "/")
  Line 565: query_params = request.GET.dict()
  Line 566: query_params.pop("next", None)
  Line 567: params = urlencode(query_params)
  
  Lines 598-600:
      if params:
          next_url += f"?{params}"
      return redirect(next_url)

  There is no validation of the 'next_url' using Django's security utilities:
  - No call to url_has_allowed_host_and_scheme()
  - No call to is_safe_url()
  - No domain whitelist checking
  - No URL sanitization

  The vulnerability is exploitable after successful authentication because:
  1. The login_user function processes the 'next' parameter before authentication
  2. After successful authentication (lines 594-597), it redirects to the unvalidated 'next_url'
  3. An attacker can craft a malicious link: /login/?next=http://evil.com/phishing
  4. When a user logs in, they will be redirected to the attacker's phishing site
</evidence>
```

The vulnerability is concrete and exploitable. An attacker can craft URLs like:
- `/login/?next=http://evil.com/phishing`
- `/login/?next=//evil.com` (protocol-relative URL)
- `/login/?next=javascript:alert(1)` (though modern browsers may block this)

This open redirect can be used for phishing attacks, session theft, or as part of a larger attack chain. Django provides built-in protection via `url_has_allowed_host_and_scheme()` which should be used to validate all redirect URLs.

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.