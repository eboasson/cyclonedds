.. include:: ../external-links.part.rst

.. index:: IDL; syntax format

.. _idl_syntax:

##########
IDL Syntax
##########

|var-project| follows the |url::omg_idl_4.2| specification for its IDL syntax. The IDL compiler does not support ``map``, ``bitset``, ``fixed``, ``any``, ``native``, ``interface`` or ``valuetype``.

.. _idl_comment_syntax:

**************
Comment Syntax
**************

IDL supports single-line and multi-line comments in a similar fashion to C/C++.

Single-line comments start with `//` and continue to the end of the line.

Multi-line comments are enclosed in `/*` and `*/`.

.. code-block:: shell

  // This is a single-line comment
  /* This is a multi-line comment
    that spans multiple lines */


.. _idl_include_file:

********************
Including Other IDLs
********************

You can include other IDL files using the `#include` directive. This allows you to reuse type definitions across multiple IDL files.

.. code-block:: shell

   #include "OtherFile.idl"

.. _idl_primitive_types:

***************
Primitive Types
***************

The table below shows the primitive types supported by the IDL compiler and the types they map to in C and C++. The aliases are other names for the same type.

.. list-table::
  :align: left
  :header-rows: 1
  :widths: 20 12 16 16 36

  * - IDL Type
    - Aliases
    - C Type
    - C++ Type
    - Description
  * - ``boolean``
    - ``n/a``
    - ``bool``
    - ``bool``
    - Boolean type, true or false
  * - ``char``
    - ``n/a``
    - ``char``
    - ``char``
    - 8-bit character
  * - ``wchar``
    - ``n/a``
    - ``wchar_t``
    - not supported
    - Wide character, a UTF-16 code unit in the data
  * - ``octet``
    - ``n/a``
    - ``uint8_t``
    - ``uint8_t``
    - 8 bits of opaque data, a type of its own that is not the same as ``uint8``
  * - ``int8``
    - ``n/a``
    - ``int8_t``
    - ``int8_t``
    - 8-bit signed integer
  * - ``uint8``
    - ``n/a``
    - ``uint8_t``
    - ``uint8_t``
    - 8-bit unsigned integer
  * - ``short``
    - ``int16``
    - ``int16_t``
    - ``int16_t``
    - 16-bit signed integer
  * - ``unsigned short``
    - ``uint16``
    - ``uint16_t``
    - ``uint16_t``
    - 16-bit unsigned integer
  * - ``long``
    - ``int32``
    - ``int32_t``
    - ``int32_t``
    - 32-bit signed integer
  * - ``unsigned long``
    - ``uint32``
    - ``uint32_t``
    - ``uint32_t``
    - 32-bit unsigned integer
  * - ``long long``
    - ``int64``
    - ``int64_t``
    - ``int64_t``
    - 64-bit signed integer
  * - ``unsigned long long``
    - ``uint64``
    - ``uint64_t``
    - ``uint64_t``
    - 64-bit unsigned integer
  * - ``float``
    - ``n/a``
    - ``float``
    - ``float``
    - 32-bit floating point number
  * - ``double``
    - ``n/a``
    - ``double``
    - ``double``
    - 64-bit floating point number
  * - ``string``
    - ``n/a``
    - ``char *``
    - ``std::string``
    - UTF-8 encoded string
  * - ``wstring``
    - ``n/a``
    - ``wchar_t *``
    - not supported
    - Wide string, UTF-16 encoded in the data

A bounded string, ``string<N>``, holds at most N bytes and maps to ``char[N+1]`` in C, a bounded wide string, ``wstring<N>``, holds at most N UTF-16 code units and maps to ``wchar_t[N+1]`` in C. The C++ binding maps a bounded string to ``std::string``.

.. _idl_arrays:

******
Arrays
******

Arrays in IDL are defined using the syntax `type name[size]`, where `type` is the element type, `name` is the name of the variable, and `size` is the number of elements. For dynamically sized arrays, see :ref:`idl_sequences`. In C, an array maps to a C array of the C type of the element, for example ``int32_t a[5]``, in C++ to a ``std::array``.

.. list-table::
  :align: left
  :header-rows: 1
  :widths: 50 50

  * - IDL Type
    - C++ Types
  * - ``boolean a[5]``
    - ``std::array<bool, 5> a``
  * - ``char a[5]``
    - ``std::array<char, 5> a``
  * - ``octet a[5]``
    - ``std::array<uint8_t, 5> a``
  * - ``int8 a[5]``
    - ``std::array<int8_t, 5> a``
  * - ``uint8 a[5]``
    - ``std::array<uint8_t, 5> a``
  * - ``short a[5]``
    - ``std::array<int16_t, 5> a``
  * - ``unsigned short a[5]``
    - ``std::array<uint16_t, 5> a``
  * - ``long a[5]``
    - ``std::array<int32_t, 5> a``
  * - ``unsigned long a[5]``
    - ``std::array<uint32_t, 5> a``
  * - ``long long a[5]``
    - ``std::array<int64_t, 5> a``
  * - ``unsigned long long a[5]``
    - ``std::array<uint64_t, 5> a``
  * - ``float a[5]``
    - ``std::array<float, 5> a``
  * - ``double a[5]``
    - ``std::array<double, 5> a``
  * - ``string a[5]``
    - ``std::array<std::string, 5> a``

.. _idl_sequences:

*********
Sequences
*********

Sequences in IDL are defined using the syntax `sequence<type>`, or `sequence<type, bound>` for a sequence that holds at most `bound` elements. They can grow and shrink dynamically, and their size is not fixed at compile time. In C, a sequence maps to a struct with a length, a maximum and a pointer to the elements, of which the name is that of the element type with ``dds_sequence_`` in front of it, in C++ to a ``std::vector``.

.. list-table::
  :align: left
  :header-rows: 1
  :widths: 34 33 33

  * - IDL Type
    - C Types
    - C++ Types
  * - ``sequence<boolean>``
    - ``dds_sequence_bool``
    - ``std::vector<bool>``
  * - ``sequence<char>``
    - ``dds_sequence_char``
    - ``std::vector<char>``
  * - ``sequence<wchar>``
    - ``dds_sequence_wchar_t``
    - not supported
  * - ``sequence<octet>``
    - ``dds_sequence_octet``
    - ``std::vector<uint8_t>``
  * - ``sequence<int8>``
    - ``dds_sequence_int8``
    - ``std::vector<int8_t>``
  * - ``sequence<uint8>``
    - ``dds_sequence_uint8``
    - ``std::vector<uint8_t>``
  * - ``sequence<short>``
    - ``dds_sequence_short``
    - ``std::vector<int16_t>``
  * - ``sequence<unsigned short>``
    - ``dds_sequence_unsigned_short``
    - ``std::vector<uint16_t>``
  * - ``sequence<long>``
    - ``dds_sequence_long``
    - ``std::vector<int32_t>``
  * - ``sequence<unsigned long>``
    - ``dds_sequence_unsigned_long``
    - ``std::vector<uint32_t>``
  * - ``sequence<long long>``
    - ``dds_sequence_long_long``
    - ``std::vector<int64_t>``
  * - ``sequence<unsigned long long>``
    - ``dds_sequence_unsigned_long_long``
    - ``std::vector<uint64_t>``
  * - ``sequence<float>``
    - ``dds_sequence_float``
    - ``std::vector<float>``
  * - ``sequence<double>``
    - ``dds_sequence_double``
    - ``std::vector<double>``
  * - ``sequence<string>``
    - ``dds_sequence_string``
    - ``std::vector<std::string>``
  * - ``sequence<wstring>``
    - ``dds_sequence_wstring``
    - not supported

.. _idl_enumerations:

************
Enumerations
************

Enumerations are typically used to define a set of named constants. In IDL, it is defined using the `enum` keyword followed by the name and a list of enumerators, and is mapped directly to a C++ enum.

The following IDL definition:

.. code-block:: shell

  enum Color
  {
    RED,
    YELLOW,
    @value(3)
    BLUE
  };

Would be converted to the following C++ code:

.. code-block:: C++

  enum class Color
  {
    RED,
    YELLOW,
    BLUE = 3
  };

.. _idl_bitmasks:

********
Bitmasks
********

Bitmasks in IDL are defined using the `bitmask` keyword followed by the name and a list of flags. They are typically used to represent a set of flags in binary form. Each flag is a bit position, which starts at 0 and counts up, unless ``@position`` sets it. The ``@bit_bound`` annotation sets the number of bits, 32 if it is absent, and with that the integer type that holds a value: 8 bits or fewer take a ``uint8_t``, up to 16 a ``uint16_t``, up to 32 a ``uint32_t`` and up to 64 a ``uint64_t``.

For example, the following IDL definition:

.. code-block:: shell

  @bit_bound(8)
  bitmask MyFlags
  {
    FLAG_ONE,
    FLAG_TWO,
    @position(5)
    FLAG_THREE
  };

Would be converted to the following C++ code:

.. code-block:: C++

  enum MyFlagsBits {
    FLAG_ONE = UINT8_C(0x1) << 0,
    FLAG_TWO = UINT8_C(0x1) << 1,
    FLAG_THREE = UINT8_C(0x1) << 5
  };
  typedef uint8_t MyFlags;

And to the following C code:

.. code-block:: C

  typedef uint8_t MyFlags;
  #define FLAG_ONE (1 << 0)
  #define FLAG_TWO (1 << 1)
  #define FLAG_THREE (1 << 5)
