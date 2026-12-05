# Case 25: django-openipam_533999b4 (verified) - checked by Saksham

## Ground truth (RepoPairBench)
- CVE: CVE-2022-4595
- CWE: CWE-707
- Fixed file: openipam/api/views/report.py
- Fixed function(s): color, get, get_ratio
- Commit: https://github.com/openipam/django-openipam/commit/a6223a1150d60cd036106ba6a8e676c1bfc3cc85

The fix (vulnerable -> patched):
```diff
--- openipam/api/views/report.py (vulnerable)
+++ openipam/api/views/report.py (patched)
@@ -1,162 +1,43 @@
 def get(self, request, format=None, **kwargs):
-        network_blocks = request.GET.get("network_blocks")
-        network_tags = request.GET.get("network_tags")
-        by_router = request.GET.get("by_router")
-        exclude_free = request.GET.get("exclude_free")
+        nac_profile_attribute = Attribute.objects.get(name="nac-profile")
+        host_owner_permission = Permission.objects.get(codename="is_owner_host")
 
-        if network_blocks:
-            show_blocks = "&".join(
-                ["show_blocks=%s" % n for n in network_blocks.split(",")]
-            )
-            url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks
-            lease_data = requests.get(
-                url, auth=("django-openipam", "ZEraWDJ1aSLsYmzvqhUT2ZL4z2xpA9Yt")
-            )
-        elif network_tags:
-            network_tags = network_tags.split(",")
-            networks = Network.objects.filter(dhcp_group__name__in=network_tags)
-            show_blocks = "&".join(
-                ["show_blocks=%s" % str(n.network) for n in networks]
-            )
-            url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks
-            lease_data = requests.get(
-                url, auth=("django-openipam", "ZEraWDJ1aSLsYmzvqhUT2ZL4z2xpA9Yt")
-            )
-        else:
-            lease_data = requests.get(
-                "https://gul.usu.edu/subnetparser.py?format=json",
-                auth=("django-openipam", "ZEraWDJ1aSLsYmzvqhUT2ZL4z2xpA9Yt"),
-            )
-
-        try:
-            lease_data = lease_data.json()
-        except ValueError:
-            return HttpResponse(
-                "Error parsing JSON from GUL",
-                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
-            )
-
-        for ld in lease_data:
-            if ld["router"] is None:
-                ld["router"] = ""
-        lease_data = sorted(
-            lease_data, key=lambda k: (k["router"], IPNetwork(k["network"]))
+        cursor = connection.cursor()
+        cursor.execute(
+            """
+            SELECT hosts.hostname AS hostname,
+                   hosts.mac AS mac,
+                   hosts.description AS description,
+                   STRING_AGG(DISTINCT((SELECT CAST(addresses.address AS VARCHAR))), ', ') AS addresses,
+                   STRING_AGG(DISTINCT(users.username), ', ') AS users,
+                   STRING_AGG(DISTINCT(groups.name), ', ') AS groups,
+                   STRING_AGG(DISTINCT(host_attr_vals.value), ', ') AS nac_profiles
+            FROM hosts
+                JOIN structured_attributes_to_hosts AS host_attrs ON hosts.mac=host_attrs.mac
+                JOIN structured_attribute_values AS host_attr_vals ON host_attrs.avid=host_attr_vals.id
+                LEFT JOIN guardian_userobjectpermission AS uop ON uop.object_pk=(SELECT CAST(hosts.mac AS VARCHAR)) AND uop.permission_id = %s
+                LEFT JOIN guardian_groupobjectpermission AS gop ON gop.object_pk=(SELECT CAST(hosts.mac AS VARCHAR)) AND gop.permission_id=%s
+                LEFT JOIN addresses ON hosts.mac=addresses.mac
+                LEFT JOIN users ON uop.user_id=users.id
+                LEFT JOIN groups ON gop.group_id=groups.id
+            WHERE host_attr_vals.aid = %s
+            AND STARTS_WITH(host_attr_vals.value, %s)
+            GROUP BY hosts.mac, hosts.hostname, hosts.description
+            """,
+            [
+                host_owner_permission.id,
+                host_owner_permission.id,
+                nac_profile_attribute.id,
+                CONFIG["NAC_PROFILE_IS_SERVER_PREFIX"],
+            ],
         )
 
-        def get_ratio(available, total):
-            ratio = 1
... (123 more lines; see the commit)
```

## The model's final report (verified, vulnerable version)
Predicted CWE: CWE-74; function: get

Now I need to look more closely at the exact vulnerability. The verifier said I didn't quote the exact code lines. Looking at the exact code, I see the vulnerability is exactly as I described. Let me also check if there's any validation or sanitization that I missed.

Actually, I notice something important. Looking at line 67: `["show_blocks=%s" % n for n in network_blocks.split(",")]`. The format string is `"show_blocks=%s"` and `n` is the value. This is using `%` formatting with `%s`. This is NOT format string vulnerability where user controls the format string itself. The user only controls the value `n`.

However, the real issue is not format string vulnerability but **parameter injection**. If `n` contains `&other_param=evil`, then after formatting we get `show_blocks=value&other_param=evil`, and when joined and included in the URL, `other_param=evil` becomes a separate parameter.

But wait, let me trace through this more carefully. If `network_blocks = "192.168.1.0/24&evil=param"`:
1. `network_blocks.split(",")` gives `["192.168.1.0/24&evil=param"]`
2. `"show_blocks=%s" % "192.168.1.0/24&evil=param"` gives `"show_blocks=192.168.1.0/24&evil=param"`
3. `"&".join(["show_blocks=192.168.1.0/24&evil=param"])` gives `"show_blocks=192.168.1.0/24&evil=param"`
4. `"https://gul.usu.edu/subnetparser.py?format=json&%s" % "show_blocks=192.168.1.0/24&evil=param"` gives `"https://gul.usu.edu/subnetparser.py?format=json&show_blocks=192.168.1.0/24&evil=param"`

Yes, `evil=param` becomes a separate parameter! This is parameter injection.

But actually, I need to think about what `%` operator does. Python's `%` operator doesn't do URL encoding. So if `n` contains `&`, it will be included as-is.

But is there ANY validation? Let me check the entire function for any validation of `network_blocks`. Looking at the code, I don't see any validation. It's taken directly from `request.GET.get("network_blocks")` and used.

Actually, let me check if there's any validation in Django itself. When you get a parameter from `request.GET.get()`, it's already URL-decoded. So if someone sends `?network_blocks=192.168.1.0%2F24%26evil%3Dparam`, it would be decoded to `192.168.1.0/24&evil=param`.

So the vulnerability stands. But I need to provide the exact quoted code as evidence.

Wait, I should also check the second path with `network_tags`. That one has `str(n.network)` which comes from the database. But an attacker might control network data in the database too.

But the primary vulnerability is with `network_blocks` which is directly user-controlled.

Let me also check if there's any other issue. Actually, I should look at the whole function to see if there's any other validation I missed.

Actually, wait. I need to check if the URL is constructed correctly. Let me look at the actual construction again:

```python
url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks
```

If `show_blocks = "show_blocks=192.168.1.0/24&evil=param"`, then the URL becomes:
`"https://gul.usu.edu/subnetparser.py?format=json&show_blocks=192.168.1.0/24&evil=param"`

This has duplicate `&`? No, it's `format=json&show_blocks=...&evil=param`. So `evil=param` is a separate parameter after `show_blocks`.

Actually, I just realized: what if the attacker sends `network_blocks` with `#fragment`? That would create `show_blocks=value#fragment`, and `#fragment` would be a URL fragment, not a parameter. But that's still injection.

What about `?`? If `network_blocks` contains `?`, it would create `show_blocks=value?something`, which is weird but maybe not exploitable.

The key issue is `&` which separates query parameters.

Actually, let me think about the actual exploit. What can an attacker do with this?

1. They can add arbitrary parameters to the request to `gul.usu.edu`
2. If `gul.usu.edu` has vulnerabilities that can be triggered via query parameters, this could be exploited
3. Even without backend vulnerabilities, this violates the principle that the frontend should control what parameters are sent to the backend

But is this actually a security vulnerability? Let me think about the CWE classification. CWE-74 is "Improper Neutralization of Special Elements in Output Used by a Downstream Component". The downstream component here is the `subnetparser.py` service. The special element is `&` which separates query parameters.

Actually, I should check if there's any URL encoding happening. No, there's no `urllib.parse.quote()` or similar.

Hmm, but actually, the `%` operator with `%s` just inserts the string as-is. So `&` characters remain `&`.

Wait, I need to provide exact code quotes. Let me get the exact lines again and provide them as evidence.

Actually, the verifier wants me to quote the exact code lines that support my claim. I need to provide:

1. The code that gets user input: `network_blocks = request.GET.get("network_blocks")`
2. The code that uses it in string formatting: `"show_blocks=%s" % n`
3. The code that builds the URL: `url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks`

And show that there's no validation or encoding.

Let me also check if there's any validation in the Django URL routing or elsewhere. Actually, the view has `permission_classes = (AllowAny,)` which means no authentication required.

OK, I think my analysis is correct. The vulnerability exists. I just need to provide the exact code quotes.

Actually, let me double-check by looking at the actual exploit. What if someone sends `network_blocks=test%26format=text`? After URL decoding in Django, this becomes `test&format=text`. Then:
- `"show_blocks=%s" % "test&format=text"` gives `"show_blocks=test&format=text"`
- URL becomes `"https://gul.usu.edu/subnetparser.py?format=json&show_blocks=test&format=text"`

Now there are TWO parameters: `format=json` AND `format=text`. The later `format=text` might override `format=json`. This could change the output format!

Actually, this is interesting. Parameter name conflicts! If the backend uses the last value, then `format=text` would override `format=json`. But we don't know what format the backend accepts.

Actually, looking at the code again, the backend service at `gul.usu.edu` probably expects certain parameters. By injecting parameters, an attacker could potentially:
1. Change the output format
2. Add filters or modify the query
3. Trigger different code paths
4. Cause errors

But is this actually exploitable for something serious? It depends on the backend service.

Actually, wait. I just realized something. The `network_blocks` parameter is meant to be a list of network blocks separated by commas. A valid network block in CIDR notation doesn't contain `&`, `=`, `?`, `#`, etc. So ANY `&` in the input is invalid and should be rejected.

The fact that the code doesn't validate that `network_blocks` contains valid network blocks is the root issue.

Actually, let me check what a valid CIDR notation looks like: `192.168.1.0/24`. It contains digits, dots, and a slash. No `&`, `=`, `?`, `#`.

So the fix would be to validate that each piece after `split(",")` is a valid network block.

Anyway, the vulnerability exists. Let me provide the exact code evidence.

Actually, I should also check if there's similar vulnerability with `network_tags`. Let me look at that code path:

```python
elif network_tags:
    network_tags = network_tags.split(",")
    networks = Network.objects.filter(dhcp_group__name__in=network_tags)
    show_blocks = "&".join(
        ["show_blocks=%s" % str(n.network) for n in networks]  # Line 77
    )
    url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks  # Line 79
```

Here `n.network` comes from the database. If an attacker can put malicious data in the `dhcp_group__name` field in the database, they could inject parameters. But that requires database access, which is a different threat model.

But actually, `n.network` is a field in the `Network` model. What type is it? Probably a string representation of a network block. Could contain `&` if someone put it there.

But the main vulnerability is with `network_blocks` which is directly user-controlled.

OK, I need to provide my final assessment with exact code quotes.

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')</type>
  <location>openipam/api/views/report.py in LeaseUsageView.get() method, lines 62-71</location>
  <root_cause>User-controlled input from network_blocks GET parameter is directly used in string formatting with % operator without validation or encoding, allowing injection of & characters that create additional query parameters in requests to the backend service.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled GET parameter "network_blocks" (line 62: network_blocks = request.GET.get("network_blocks"))</source>
  <propagation>
    1. Input is split by commas without validation (line 66: network_blocks.split(","))
    2. Each piece is formatted into query string without encoding (line 67: "show_blocks=%s" % n)
    3. Formatted strings are joined with "&" (line 66-67: "&".join(["show_blocks=%s" % n for n in network_blocks.split(",")]))
    4. Result is inserted into URL without encoding (line 69: url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks)
  </propagation>
  <sink>HTTP request to backend service with injected parameters (line 70-71: lease_data = requests.get(url, auth=(...)))</sink>
</trigger_path>

<evidence>
  <![CDATA[
  Exact vulnerable code lines from openipam/api/views/report.py:

  Line 62: network_blocks = request.GET.get("network_blocks")
  Line 66-67: show_blocks = "&".join(["show_blocks=%s" % n for n in network_blocks.split(",")])
  Line 69: url = "https://gul.usu.edu/subnetparser.py?format=json&%s" % show_blocks
  Line 70-71: lease_data = requests.get(url, auth=("django-openipam", "ZEraWDJ1aSLsYmzvqhUT2ZL4z2xpA9Yt"))

  Exploitation example:
  Attacker sends: GET /api/reports/leaseusage/?network_blocks=192.168.1.0/24&evil=param
  Django decodes to: network_blocks = "192.168.1.0/24&evil=param"
  show_blocks becomes: "show_blocks=192.168.1.0/24&evil=param"
  URL becomes: "https://gul.usu.edu/subnetparser.py?format=json&show_blocks=192.168.1.0/24&evil=param"
  Result: "evil=param" is injected as a separate query parameter sent to the backend service.

  No validation or encoding is performed on network_blocks input. The % operator does not perform URL encoding,
  allowing & characters to be included in the final URL as parameter separators.
  ]]>
</evidence>
```

<revision_status>CONFIRMED</revision_status>
<revision_note>The exact code evidence confirms the parameter injection vulnerability. User input from network_blocks parameter is directly used in string formatting without validation or encoding, allowing injection of & characters that create additional query parameters in backend requests.</revision_note>

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.