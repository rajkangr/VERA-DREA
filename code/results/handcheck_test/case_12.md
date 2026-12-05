# Case 12: tensorflow_2b5e4ebf (drea) - checked by Tamanna

## Ground truth (RepoPairBench)
- CVE: CVE-2021-37668
- CWE: CWE-369
- Fixed file: tensorflow/python/kernel_tests/array_ops_test.py
- Fixed function(s): testUnravelIndexZeroDim
- Commit: https://github.com/tensorflow/tensorflow/commit/a776040a5e7ebf76eeb7eb923bf1ae417dd4d233

The fix (vulnerable -> patched):
```diff
--- tensorflow/python/kernel_tests/array_ops_test.py (vulnerable)
+++ tensorflow/python/kernel_tests/array_ops_test.py (patched)
@@ -2,7 +2,7 @@
     with self.cached_session():
       for dtype in [dtypes.int32, dtypes.int64]:
         with self.assertRaisesRegex(errors.InvalidArgumentError,
-                                    "index is out of bound as with dims"):
+                                    "dims cannot contain a dim of zero"):
           indices = constant_op.constant([2, 5, 7], dtype=dtype)
           dims = constant_op.constant([3, 0], dtype=dtype)
           self.evaluate(array_ops.unravel_index(indices=indices, dims=dims))
```

## The model's final report (drea, vulnerable version)
Predicted CWE: CWE-190; function: ?

```xml
<security_assessment>VULNERABLE</security_assessment>

<vulnerability>
  <type>CWE-190 Integer Overflow or Wraparound</type>
  <location>/tensorflow/core/kernels/unravel_index_op.cc lines 58-59 and 62-65</location>
  <root_cause>The unravel_index operation computes the product of dimensions using Eigen's prod() function without overflow checking. When the product exceeds the integer type limit (INT32_MAX or INT64_MAX), it wraps around, leading to incorrect bounds checking and potentially allowing out-of-bounds access or incorrect results.</root_cause>
</vulnerability>

<trigger_path>
  <source>Attacker-controlled dims tensor input to tf.unravel_index()</source>
  <propagation>
    1. Attacker provides dimension values whose product exceeds integer limit
    2. dims.prod() computation in Eigen Tensor library overflows (line 58-59)
    3. Overflowed/wrapped value stored in dims_prod variable
    4. Bounds check uses incorrect dims_prod value (line 62-65)
    5. Subsequent computations use wrong strides values (lines 76-78, 87-89)
    6. Final output coordinates are incorrect due to overflowed calculations
  </propagation>
  <sink>Incorrect bounds check at line 63: index &lt; dims_prod where dims_prod is overflowed</sink>
</trigger_path>

<evidence>
  Vulnerable code from /tensorflow/core/kernels/unravel_index_op.cc:
  
  Line 58-59 (overflow in product computation):
  ```cpp
  Eigen::Tensor&lt;Tidx, 0, Eigen::RowMajor&gt; dims_prod_eigen = dims.prod();
  Tidx dims_prod = dims_prod_eigen();
  ```
  
  Line 62-65 (incorrect bounds check using overflowed value):
  ```cpp
  const Tidx* indices = indices_tensor.flat&lt;Tidx&gt;().data();
  int64 size = indices_tensor.NumElements();
  bool check = std::all_of(indices, indices + size,
                           [&](Tidx index) { return index &lt; dims_prod; });
  OP_REQUIRES(ctx, check,
              errors::InvalidArgument("index is out of bound as with dims"));
  ```

  The vulnerability exists because:
  1. No overflow checking is performed before computing dims.prod()
  2. When product overflows, dims_prod contains incorrect wrapped value
  3. The bounds check uses this incorrect value, potentially allowing out-of-bounds indices to pass validation
  4. Subsequent stride computations also use overflowed dimension products
  5. Unlike other TensorFlow ops (reshape_op, one_hot_op), unravel_index_op doesn't include tensorflow/core/util/overflow.h or use MultiplyWithoutOverflow() utility
  
  Example attack scenario for int32:
  ```python
  # dims = [46341, 46341]
  # 46341 * 46341 = 2,147,488,281 > INT32_MAX (2,147,483,647)
  # Product overflows to -8,634 (wrapped value)
  # Bounds check: index &lt; -8634 always false for non-negative indices
  # Could incorrectly reject valid indices or accept invalid ones depending on wrap value
  ```
</evidence>
```

## Your answer (put it in handcheck_test.csv)
right / lucky / unsure, plus one line saying why.