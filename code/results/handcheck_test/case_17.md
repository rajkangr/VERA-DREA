# Case 17: mprweb_306f60dc (verified) - checked by Saksham

## Ground truth (RepoPairBench)
- CVE: CVE-2022-31185
- CWE: CWE-200
- Fixed file: aurweb/routers/accounts.py
- Fixed function(s): account_register_post
- Commit: https://github.com/makedeb/mprweb/commit/d13e3f2f5a9c0b0f6782f35d837090732026ad77

The fix (vulnerable -> patched):
```diff
--- aurweb/routers/accounts.py (vulnerable)
+++ aurweb/routers/accounts.py (patched)
@@ -2,7 +2,7 @@
     request: Request,
     U: str = Form(default=str()),  # Username
     E: str = Form(default=str()),  # Email
-    H: str = Form(default=False),  # Hide Email
+    H: str = Form(default="off"),  # Hide Email
     BE: str = Form(default=None),  # Backup Email
     R: str = Form(default=""),  # Real Name
     HP: str = Form(default=None),  # Homepage
@@ -45,13 +45,19 @@
         models.AccountType, models.AccountType.AccountType == "User"
     ).first()
 
+    # Check if we should turn on HideEmail.
+    if H == "on":
+        hide_email = 1
+    else:
+        hide_email = 0
+
     # Create a user given all parameters available.
     with db.begin():
         user = db.create(
             models.User,
             Username=U,
             Email=E,
-            HideEmail=H,
+            HideEmail=hide_email,
             BackupEmail=BE,
             RealName=R,
             Homepage=HP,
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-642; function: account_register_post

Based on my analysis of the `db.create()` function, I can now complete the assessment. The `db.create()` function simply creates a SQLAlchemy model instance and adds it to the session with no validation or sanitization. This confirms that user-controlled email addresses pass through unchanged to the database, validating my original vulnerability finding.

<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE - 642: External Control of Critical State Data</type>
  <location>/aurweb/routers/accounts.py account_register_post function</location>
  <root_cause>The account registration process creates user accounts with email addresses without verifying ownership. The db.create() function passes user-controlled email values directly to the database without any validation of email ownership, only format validation.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker submits POST request to account registration endpoint with victim's email address (E parameter)</source>
  <propagation>
    1. Attacker submits registration form with victim's email address (E parameter)
    2. CAPTCHA validation passes (if enabled)
    3. process_account_form validates email format but not ownership via invalid_email() function
    4. db.create() passes email value unchanged to SQLAlchemy User model constructor
    5. User model passes email to database via SQLAlchemy without ownership verification
    6. Account exists in system with victim's email address
  </propagation>
  <sink>Database storage of unverified email address (db.create() -> SQLAlchemy -> Database)</sink>
</trigger_path>

<evidence>
The db.create() function in /aurweb/db.py (lines 129-137) shows no validation or sanitization:

```python
def create(Model: Base, *args, **kwargs) -> Base:
    """
    Create a record and add() it to the database session.

    :param Model: Declarative ORM class
    :return: Model instance
    """
    instance = Model(*args, **kwargs)
    return add(instance)
```

The User model constructor in /aurweb/models/user.py (line 43) passes all fields directly:

```python
class User(Base):
    # ...
    def __init__(self, *, Passwd: str = None, **kwargs):
        if Passwd:
            self.update_password(Passwd)
        super().__init__(**kwargs, Passwd=str())
```

Email validation only checks format, not ownership in /aurweb/users/validate.py:

```python
def invalid_email(*, E=None, user=None, request=None, errors=None, **kwargs):
    if E:
        try:
            validate_email(E)  # Only format validation, no ownership check
        except (EmailUndeliverableError, EmailNotValidError):
            if request.user.is_authenticated():
                errors["E"] = "The email address is invalid."
            else:
                errors["email"] = "The email address is invalid."
```

The validation occurs before db.create() is called, but only validates email format using the email_validator library. There is no mechanism to verify that the user actually owns or controls the email address being registered.
</evidence>

<revision_status>CONFIRMED</revision_status>
<revision_note>Analysis of the db.create() function confirmed it passes user input unchanged to the database without validation or sanitization. The email validation only checks format, not ownership, allowing attackers to register accounts with any valid-looking email address.</revision_note>

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.