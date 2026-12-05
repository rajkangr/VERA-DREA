# Case 01: calibre-web_ad9c9cd4 (verified) - checked by Saksham

## Ground truth (RepoPairBench)
- CVE: CVE-2021-3987
- CWE: CWE-284, CWE-862
- Fixed file: cps/shelf.py
- Fixed function(s): create_shelf
- Commit: https://github.com/janeczku/calibre-web/commit/bcdc97641447965af486964537f3821f47b28874

The fix (vulnerable -> patched):
```diff
--- cps/shelf.py (vulnerable)
+++ cps/shelf.py (patched)
@@ -1,3 +1,7 @@
 def create_shelf():
-    shelf = ub.Shelf()
-    return create_edit_shelf(shelf, page_title=_(u"Create a Shelf"), page="shelfcreate")
+    if not current_user.role_edit_shelfs() and request.method == 'POST':
+        flash(_(u"Sorry you are not allowed to create a public shelf"), category="error")
+        return redirect(url_for('web.index'))
+    else:
+        shelf = ub.Shelf()
+        return create_edit_shelf(shelf, page_title=_(u"Create a Shelf"), page="shelfcreate")
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-79; function: ?

Based on my comprehensive analysis, I can now provide a definitive security assessment. The code contains a concrete Cross-Site Scripting (XSS) vulnerability due to improper output escaping of user-controlled shelf names.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-79 Cross-Site Scripting (XSS)</type>
  <location>/cps/templates/layout.html line 139 and /cps/jinjia.py lines 52-69 (shortentitle filter)</location>
  <root_cause>The shelf name (title) from user input is displayed in the sidebar using the `shortentitle` filter which only truncates text but does NOT perform HTML escaping. User-controlled shelf names can contain HTML/JavaScript that gets executed when rendered in users' browsers.</root_cause>
</vulnerability>

<trigger_path>
  <source>User submits shelf creation/edit form with malicious shelf title containing HTML/JavaScript payload</source>
  <propagation>
    1. Shelf title extracted from form: `shelf_title = to_save.get("title", "")` in /cps/shelf.py line 250
    2. Direct assignment to shelf object: `shelf.name = shelf_title` in line 252
    3. Stored in database without sanitization
    4. Retrieved and displayed in sidebar template: `{{shelf.name|shortentitle(40)}}` in /cps/templates/layout.html line 139
    5. `shortentitle` filter truncates but doesn't escape HTML (returns `res.strip()` without escaping)
  </propagation>
  <sink>HTML rendering of unescaped shelf name in browser sidebar</sink>
</trigger_path>

<evidence>
  Vulnerable code in /cps/templates/layout.html line 139:
  ```html
  {{shelf.name|shortentitle(40)}}
  ```

  The `shortentitle` filter in /cps/jinjia.py lines 52-69:
  ```python
  @jinjia.app_template_filter('shortentitle')
  def shortentitle_filter(title, thresh=30):
      # ... truncation logic ...
      res = title[:thresh] + "..."
      return res.strip()  # Returns raw string without HTML escaping!
  ```

  Shelf name assignment in /cps/shelf.py:
  ```python
  shelf_title = to_save.get("title", "")  # Line 250 - direct from user input
  shelf.name = shelf_title  # Line 252 - no validation or sanitization
  ```

  Existing protection mechanisms are insufficient:
  1. Jinja2 autoescape is enabled but bypassed because `shortentitle` filter returns raw string
  2. No input validation of shelf name length or content
  3. No HTML escaping before storing in database
  4. No output escaping in the `shortentitle` filter or when using it

  Attack Example: User creates shelf with name `"><script>alert('XSS')</script>`
  Result: Script executes when any user views the sidebar containing this shelf name
</evidence>
```

The vulnerability is concrete and exploitable:
1. **Attacker-controlled input**: Shelf title from form submission
2. **Insufficient validation**: No HTML escaping or sanitization
3. **Dangerous sink**: `shortentitle` filter returns raw HTML without escaping
4. **Impact**: XSS execution in victim's browser when viewing sidebar

The vulnerability affects the `create_shelf` function indirectly through the `create_edit_shelf` function that it calls, as both functions handle shelf title input the same way.

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.