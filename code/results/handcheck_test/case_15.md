# Case 15: omero-web_c1e78bce (drea) - checked by Renan

## Ground truth (RepoPairBench)
- CVE: CVE-2025-54791
- CWE: CWE-209
- Fixed file: omeroweb/webadmin/views.py
- Fixed function(s): forgotten_password, getGuestConnection
- Commit: https://github.com/ome/omero-web/commit/8aa2789e8f759c73f1517abe9a0abd44e86644ad

The fix (vulnerable -> patched):
```diff
--- omeroweb/webadmin/views.py (vulnerable)
+++ omeroweb/webadmin/views.py (patched)
@@ -30,14 +30,13 @@
                         conn._waitOnCmd(handle)
                     finally:
                         handle.close()
-                    error = "Password was reset. Check your mailbox."
                     form = None
                 except omero.CmdError as exp:
                     logger.error(exp.err)
-                    try:
-                        error = exp.err.parameters[exp.err.parameters.keys()[0]]
-                    except Exception:
-                        error = exp
+
+                # always return the same message to prevent information leakage
+                error = "Password was reset. Check your mailbox."
+
     else:
         form = ForgottonPasswordForm()
 
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-204; function: ?

Now I'll provide my final security assessment:

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-204: Observable Response Discrepancy (User Enumeration)</type>
  <location>/omeroweb/webadmin/views.py lines 395-400</location>
  <root_cause>The password reset error handling exposes internal OMERO error messages to users, allowing attackers to distinguish between different error conditions and enumerate valid usernames.</root_cause>
</vulnerability>

<trigger_path>
  <source>User-controlled username and email parameters in POST request to forgotten_password view</source>
  <propagation>
    1. User submits password reset request with username and email<br/>
    2. Form validates inputs but doesn't prevent OMERO command errors<br/>
    3. If omero.CmdError occurs, the code extracts the first error parameter<br/>
    4. Error message is assigned to 'error' variable and displayed to user<br/>
    5. Different error messages for "user not found" vs "email doesn't match" allow user enumeration
  </propagation>
  <sink>Display of error messages to user in template rendering</sink>
</trigger_path>

<evidence>
  Vulnerable code in lines 395-400:
  ```python
  except omero.CmdError as exp:
      logger.error(exp.err)
      try:
          error = exp.err.parameters[exp.err.parameters.keys()[0]]
      except Exception:
          error = exp
  ```

  This code exposes internal OMERO error messages. An attacker can:
  1. Submit password reset for username "testuser" with wrong email
  2. If OMERO returns error parameter like {"error": "Email doesn't match for user testuser"}, attacker knows user exists
  3. If OMERO returns {"error": "User testuser not found"}, attacker knows user doesn't exist
  4. By trying different usernames, attacker can enumerate valid users

  The error messages are displayed to users via the template context:
  ```python
  context = {
      "error": error,
      "form": form,
      "build_year": build_year,
      "omero_version": omero_version,
  }
  return render(request, template, context)
  ```

  No rate limiting exists, allowing unlimited enumeration attempts. The form validation (lines 374-376) validates server selection but doesn't prevent user enumeration through error messages.
</evidence>
```

**Additional Note:** There's also a potential `IndexError` vulnerability in `Connector.lookup_host_and_port()` if an attacker bypasses form validation, but the primary exploitable vulnerability is the user enumeration through observable response discrepancies.

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.