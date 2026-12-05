# Case 08: docassemble_b12e328f (drea) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2024-27292
- CWE: CWE-706
- Fixed file: docassemble_base/docassemble/base/functions.py
- Fixed function(s): filename_invalid
- Commit: https://github.com/jhpyle/docassemble/commit/97f77dc486a26a22ba804765bfd7058aabd600c9

The fix (vulnerable -> patched):
```diff
--- docassemble_base/docassemble/base/functions.py (vulnerable)
+++ docassemble_base/docassemble/base/functions.py (patched)
@@ -1,5 +1,5 @@
 def filename_invalid(filename):
-    if '../' in filename:
+    if '../' in filename or filename.startswith('/'):
         return True
     if re.search(r'[^A-Za-z0-9\_\.\-\/ ]', filename):
         return True
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-22; function: filename_invalid

Based on my thorough analysis of the `filename_invalid` function and its usage throughout the codebase, I have identified a concrete security vulnerability. Let me present my findings:

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')</type>
  <location>docassemble_base/docassemble/base/functions.py:filename_invalid function and its callers</location>
  <root_cause>The filename_invalid function allows forward slashes (/) in filenames while only checking for '../' pattern, enabling directory traversal attacks when combined with os.path.join() operations in dependent code.</root_cause>
</vulnerability>

<trigger_path>
  <source>User-controlled filename input through endpoints like /packagestatic/&lt;package&gt;/&lt;path:filename&gt;</source>
  <propagation>
    1. User provides a filename like "templates/../../config.py" or "data/static/../../../etc/passwd"<br/>
    2. The filename passes through filename_invalid() validation (contains no '../' pattern, only alphanumeric characters, underscores, periods, hyphens, slashes, and spaces)<br/>
    3. The validated filename is passed to Path() or os.path.join() with a base directory<br/>
    4. Path traversal occurs as the filename contains relative directory navigation
  </propagation>
  <sink>os.path.join() in SavedFile class or Path() constructor with user-controlled filename component</sink>
</trigger_path>

<evidence>
  **Vulnerable validation logic in filename_invalid():**
  ```python
  def filename_invalid(filename):
      if '../' in filename:
          return True
      if re.search(r'[^A-Za-z0-9\_\.\-\/ ]', filename):  # Allows forward slash (/)
          return True
      if len(filename) > 268:
          return True
      return False
  ```

  **Insufficient protection:**
  1. Only checks for '../' but not other traversal patterns like '..\', '..%2f', or absolute paths starting with '/'
  2. Explicitly allows '/' character (in regex pattern `/`), enabling path traversal within the same directory structure
  3. Filenames like "templates/../config.py" would pass validation (no '../' string present)

  **Dangerous usage in SavedFile class (docassemble/webapp/files.py):**
  ```python
  if self.subdir and self.subdir != '' and self.subdir != 'default':
      self.path = os.path.join(self.directory, self.subdir, self.filename)
  else:
      self.path = os.path.join(self.directory, self.filename)
  ```

  **Example exploit scenario:**
  - Attacker provides filename: "data/../../../../../etc/passwd"
  - filename_invalid() returns False (contains no '../' string, only valid characters)
  - os.path.join('/base/path', 'data/../../../../../etc/passwd') resolves to '/etc/passwd'
  - File outside restricted directory is accessed

  **Additional evidence of unsafe pattern:**
  Multiple routes in server.py have commented-out sanitization:
  ```python
  # filename = re.sub(r'[^A-Za-z0-9\-\_\. ]', '', filename)  # Would remove slashes but is commented out
  ```
  This indicates the maintainers recognized the need for stricter sanitization but didn't implement it consistently.
</evidence>
```

The vulnerability exists because the `filename_invalid()` function's validation logic is insufficient to prevent path traversal attacks. While it checks for the literal string `../`, it allows forward slashes in filenames and doesn't prevent other traversal patterns. When combined with `os.path.join()` operations in dependent code (like the `SavedFile` class), this enables attackers to traverse outside restricted directories and access sensitive system files.

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.