# Case 30: kiwi_06fdf927 (verified) - checked by Raj

## Ground truth (RepoPairBench)
- CVE: CVE-2023-36809
- CWE: CWE-434, CWE-79
- Fixed file: tcms/testplans/models.py
- Fixed function(s): tree_view_html
- Commit: https://github.com/kiwitcms/kiwi/commit/195ea53eaaf360c19227c864cc0fe58910032c3c

The fix (vulnerable -> patched):
```diff
--- tcms/testplans/models.py (vulnerable)
+++ tcms/testplans/models.py (patched)
@@ -43,6 +43,7 @@
             if test_plan.pk == self.pk:
                 active_class = "active"
 
+            plan_name = bleach_input(test_plan.name)
             result += f"""
                 <!-- begin-node -->
                 <div class="list-group-item {active_class}" style="border: none">
@@ -58,7 +59,7 @@
                                 <div class="list-view-pf-description">
                                     <div class="list-group-item-text">
                                         <a href="{test_plan.get_absolute_url()}">
-                                            TP-{test_plan.pk}: {test_plan.name}
+                                            TP-{test_plan.pk}: {plan_name}
                                         </a>
                                     </div>
                                 </div>
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-79; function: tree_view_html

Perfect! The exploration confirms that `tree_as_list()` does NOT perform any escaping, sanitization, or security checks on the `test_plan.name` field. It simply returns a queryset of TestPlan objects with their fields intact.

The trigger path remains valid:
1. User-controlled `test_plan.name` enters the system
2. `tree_as_list()` retrieves the data without modification
3. `tree_view_html()` directly interpolates the unescaped name into HTML
4. Template uses `|safe` filter, disabling Django's automatic escaping
5. Browser executes any embedded JavaScript

My original analysis holds. Let me provide the final assessment with the confirmed findings.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')</type>
  <location>tcms/testplans/models.py in tree_view_html() method, line ~231</location>
  <root_cause>The function directly interpolates user-controlled test_plan.name into HTML without proper escaping, and the template uses the |safe filter, marking the HTML as safe for rendering. This allows arbitrary JavaScript execution when malicious HTML/script content is stored in a test plan name.</root_cause>
</vulnerability>

<trigger_path>
  <source>User-controlled input via test plan name field through web forms or RPC API</source>
  <propagation>
    1. User submits malicious test plan name (e.g., "&lt;script&gt;alert('XSS')&lt;/script&gt;") via form or RPC
    2. Name is saved to database without HTML validation
    3. tree_as_list() retrieves the test plan data (including name) from database - NO transformation or escaping occurs
    4. tree_view_html() reads name from tree_as_list() result and interpolates it into HTML: "TP-{test_plan.pk}: {test_plan.name}"
    5. Template renders with |safe filter: {{ object.tree_view_html|safe }}
    6. Browser executes embedded JavaScript
  </propagation>
  <sink>HTML generation in tree_view_html() method where user-controlled data is directly embedded without escaping</sink>
</trigger_path>

<evidence>
  Vulnerable code in tree_view_html() method (line 231):
  ```python
  <a href="{test_plan.get_absolute_url()}">
      TP-{test_plan.pk}: {test_plan.name}
  </a>
  ```
  
  tree_as_list() method does NOT escape or validate name field:
  ```python
  def tree_as_list(self):
      """
      Returns the entire tree family as a list of TestPlan
      object with additional fields from tree_queries!
      """
      plan = TestPlan.objects.with_tree_fields().get(pk=self.pk)
      tree_root = plan.ancestors(include_self=True).first()
      result = tree_root.descendants(include_self=True)
      return result
  ```
  
  Template usage with |safe filter (from exploration):
  ```html
  {{ object.tree_view_html|safe }}
  ```
  
  Why existing checks are insufficient:
  1. tree_as_list() only retrieves data - performs NO escaping or validation on test_plan.name
  2. tree_view_html() directly embeds unescaped test_plan.name into HTML
  3. The |safe filter prevents Django's automatic HTML escaping
  4. No HTML escaping, sanitization, or validation occurs anywhere in the data flow
  5. test_plan.name field accepts arbitrary 255-character strings without content restrictions
</evidence>
<revision_status>CONFIRMED</revision_status>
<revision_note>The investigation of tree_as_list() confirmed it does NOT escape, sanitize, or validate the test_plan.name field - it simply returns the raw data. This validates the original trigger path and confirms the XSS vulnerability exists in tree_view_html().</revision_note>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.