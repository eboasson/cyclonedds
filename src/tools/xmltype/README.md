# xmltype

`xmltype` reads DDS XML type definitions, creates Cyclone DDS endpoints, and
shows what a reader receives when a writer sends a sample. The writer and
reader can use different versions of a type. No IDL compilation or generated
application code is needed.

Use it interactively to inspect TypeObjects, serialized data and keys, or
give it an expected outcome to check in a script or CTest. The
[regression guide](tests/README.md) describes the XTypes 1.3 cases and how
to add one.

## Build and try it

From the repository root, with a [configured Cyclone DDS build](../../../README.md#building-eclipse-cyclone-dds)
in `build`, run the following in a POSIX shell. Adjust the binary directory
if your generator puts executables in a configuration-specific directory.

```sh
cmake --build build --target xmltype
export PATH="$PWD/build/bin:$PATH"
cd src/tools/xmltype/tests/omissions
xmltype -r 2 -c 11001 -E POLICY=trim -f xml \
  types.xml Omissions::Wide/Omissions::Narrow long_string.xml
```

The [writer sample](tests/omissions/long_string.xml) contains the text
`Ab!?xyz`. The reader allows four characters. In the output, find the
received `<sample>` after the TypeObjects and the echoed input. Its text is
`Ab!?` and its trailing guard is `3235823838` (`0xc0dec0de`).

To turn that observation into a regression check, give `-e` the
[expected reader sample](tests/omissions/exact.xml). The following command
checks every field and exits zero on success. Use `-r 1` to repeat it with
XCDR1.

```sh
xmltype -r 2 -c 11001 -E POLICY=trim -e exact.xml \
  types.xml Omissions::Wide/Omissions::Narrow long_string.xml
```

The target requires `ENABLE_TYPELIB`, `BUILD_DYNTYPELIB` and `BUILD_XMLTYPE`,
which are enabled in a default native build. To install the executable,
configure with `-DINSTALL_XMLTYPE=ON`. Shared builds also require
`INSTALL_DYNTYPELIB=ON` for installation.

## Command line

```text
xmltype [options] LIB.xml... TYPE[/TYPE] [SAMPLE ...]
xmltype [options] [-d DISCARD.xml] -e EXPECTED.xml LIB.xml... WRITER[/READER] INPUT.xml
xmltype [options] -q POLICY LIB.xml... WRITER[/READER]
xmltype [options] -I LIB.xml... TYPE LABEL INPUT.xml [LABEL INPUT.xml ...]
```

Put options first. The leading `.xml` operands are type libraries, loaded
in order. Put a library defining a dependency before the library that uses
it. A single type name selects it for both endpoints. In `Writer/Reader`,
the name on the left describes the data sent, and the one on the right
describes the data taken. Use scoped names such as `Omissions::Wide`.
Use a leading `::` for an exact name lookup if several types share a
suffix. Run `xmltype` without arguments to print the usage summary.

### Inspect a sample

Without `-e`, `-q` or `-I`, the tool prints the complete type descriptions and
any samples it takes. It accepts multiple sample files. A subsequent type
name replaces the current endpoints for the files that follow it.
`Writer/` creates only a writer and `/Reader` creates only a reader. A
standalone reader can keep waiting for a writer. Use a common domain,
topic, partition and a transport that connects the processes when using
these forms with another application.

A line marked `[key]` (or `<!-- key -->` in XML output) is a DDS
instance-state notification with no valid sample data. It can appear
after the writer is deleted.

| Option | Effect |
|---|---|
| `-f json` or `-f xml` | Select the format of received samples. The default is JSON. XML sample files are accepted in either mode. |
| `-M` | Include minimal TypeObjects alongside the complete type descriptions. |
| `-C` | Before writing an XML sample, print the encoding and hex dumps of its serialized data and key. Each dump omits the four-byte encapsulation header. |
| `-CC` | Also disassemble the generated writer and reader serialization descriptors. |

The key dump shows the writer's serialized key. It does not report an RTPS
KeyHash or an instance handle. Diagnostic mode also accepts `.bin` samples
containing serialized data **with** its four-byte encapsulation header.
The default binary input path validates the data. The diagnostic option
`-R` bypasses that validation and is intended only for trusted test data.

### Check a result

Each checked invocation creates one writer and one reader on the same
participant. Use a separate-domain or separate-process test to exercise
remote type discovery.

| Expected outcome | What `xmltype` checks |
|---|---|
| Delivery (`-e EXPECTED.xml`) | Both endpoints match. The writer sends `INPUT.xml`. The reader takes valid data equal to `EXPECTED.xml`, interpreted using the reader's type. |
| Discard (`-d DISCARD.xml -e EXPECTED.xml`) | Both writes succeed. The reader receives only the second input, which must equal the expectation. Distinct source timestamps identify the two writes even when their values are identical. |
| Incompatibility (`-q POLICY`) | Both endpoints report the requested incompatible QoS policy and neither matches. No sample is supplied. Use `type-consistency` or a positive decimal policy ID. |
| Instance identity (`-I`) | Both endpoints match using one type. After each write the reader must receive the full input value. Equal labels must reuse a handle and different labels must have distinct handles on each endpoint. |

For example, in the same [omissions directory](tests/omissions/), change
the reader's policy to discard. The fitting sample proves that the endpoints
were able to exchange data after the oversized write. The check observes
delivery and does not identify which internal function discarded the sample.

```sh
xmltype -r 2 -c 11001 -E POLICY=discard -d long_string.xml -e fitting.xml \
  types.xml Omissions::Wide/Omissions::Narrow fitting.xml
```

In that directory, the same pair can also test incompatibility. Here
`00001` requires the declared bounds to be checked, so the wide writer and
narrow reader must report incompatible type consistency before any write.

```sh
xmltype -r 2 -c 00001 -E POLICY=trim -q type-consistency \
  types.xml Omissions::Wide/Omissions::Narrow
```

For an identity check, supply a label and an XML file for each write.
Labels are expectations supplied by the caller. They are never sent as
sample data. For example, from [the identity fixtures](tests/instance_identity/),
update the non-key fields of `A`, change the sequence key to select `B`,
then revisit `A`. Add `-C` to see the key bytes for each write.

```sh
xmltype -r 2 -c 11001 -I -E ELEMENT=Cell cell.xml keyed.xml Identity::Keyed \
  A base.xml A update.xml B one.xml A base.xml
```

`-I` prints the writer lookup handle and the instance handle from the
reader's sample information. It also checks the reader's lookup for that
key. Handle numbers are opaque. Compare their reuse within an endpoint
and run, even if the printed numbers happen to agree across endpoints.

Checked runs allow five seconds for matching or incompatible QoS, and a
separate five seconds for sample delivery. A mismatch prints the expected
and received values. Use the exit status in scripts.

| Status | Meaning |
|---|---|
| `0` | The check passed, or diagnostic processing completed. A diagnostic run makes no assertion about matching or delivery. |
| `1` | An error or failed expectation. See the diagnostic on stderr. |
| `2` | Invalid command syntax or option usage. |
| `77` | During a check with `-r 1` or `-r 2`, a local topic could not be created and its descriptor excludes the requested representation. No matching result is available. |

### Representation and endpoint settings

| Option | Effect |
|---|---|
| `-r N` | Select XCDR1 (`1`) or XCDR2 (`2`). Omitting the option or giving `0` leaves the choice to Cyclone. |
| `-x EXT` | Set the extensibility of types in the libraries that do not set one, as `idlc -x` does: `final` (the default), `appendable` or `mutable`. It applies to structs without a base and to unions; a derived struct has its base's extensibility, and enums and bitmasks are appendable with `appendable` and final otherwise. XTypes 1.3 (7.3.1.2.1.8) and other vendors' XML make such types appendable, so use `-x appendable` to read their libraries as they do. |
| `-L` | Build the topic descriptors with `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS`, which flattens an array of typedef'd arrays into one array as Cyclone DDS 11.1 and earlier do. In XCDR2 the flattened array has at most one DHEADER, rather than one for the outer array and one for each inner array whose elements are not primitive. XCDR1 does not change. |
| `-c BITS` | Set the five type-consistency flags described below. The policy kind is `ALLOW_TYPE_COERCION`. |
| `-i ID` | Select the DDS domain. The default is `DDS_DOMAIN_DEFAULT`. |
| `-P NAME` | Select a partition for the endpoints. The default is the DDS default partition. |
| `-T NAME` | Override the topic name. Diagnostic runs use `T`. Each checked invocation chooses a unique topic by default. Keep an overridden check topic isolated from unrelated endpoints. |
| `-s SEC` | Pause after creating endpoints, for example to allow time for discovery. |

The five digits of `-c`, from left to right, enable **ignore sequence
bounds**, **ignore string bounds**, **ignore member names**, **prevent type
widening**, and **force type validation**. The command-line default is
`11000`. The CTest helper uses `11001` to force validation while still
allowing widening and ignoring string and sequence bounds.

## Write a type library and a sample

Save this minimal type library as `sensor.xml` and the sample below it as
`reading.xml` in the same directory.

```xml
<dds>
  <types>
    <module name="Sensor">
      <struct name="Reading" extensibility="mutable">
        <member name="station" id="1" type="uint32" key="true"/>
        <member name="value" id="2" type="int32"/>
      </struct>
    </module>
  </types>
</dds>
```

```xml
<sample><station>7</station><value>-12</value></sample>
```

From that directory, the following command checks a round trip and shows
the descriptors and the separate data and key dumps. The data includes
both fields, and the key contains only `station`.

```sh
xmltype -r 2 -c 11001 -CC -e reading.xml sensor.xml Sensor::Reading reading.xml
```

In sample XML, struct fields use their member names. Nest elements for a
nested struct, and use an `<item>` element per sequence or array element.
For unions, supply `<discriminator>` and the selected arm when one is
active. Omitting an optional field leaves it absent. An empty element
can express a present empty string or sequence. Checked runs reject
unknown struct member names in both the writer input and reader expectation.

A struct, union, enum, bitmask or module can restrict the data
representations of the types, as `@data_representation` does in IDL, with
the attribute `data_representation` of the RTI schema, or its synonym
`allowed_data_representation`. The value combines `xcdr`, `xcdr2` and `xml`
with `|`, for example `data_representation="xcdr2"`. The XTypes XML has no
such attribute. A type without one has that of the innermost module with
one, and a topic allows only what all types in it allow; see the
[data representation cases](tests/data_representation/CMakeLists.txt).

### Parameterize XML with `-E`

With `-E`, variable expansion applies to attribute values and element text
in type libraries, inputs and expectations. For example, the quick start sets
`POLICY=trim` for `tryConstruct="${POLICY:?set POLICY}"` in
[types.xml](tests/omissions/types.xml). Without `-E`, dollar signs and
backslashes are literal.

Pass assignments as `-E NAME=value ...` before the first file. The last
assignment to a name wins, including an empty value. Unassigned names
are looked up in the environment. Names use ASCII letters, digits and
underscores and cannot start with a digit. Quote arguments containing
spaces, for example `-E 'LABEL=front left'`. Use `--` before a filename
such as `model=v2.xml` to end option and assignment parsing.

The XML expander supports `$VAR`, `${VAR}`, `${VAR:-default}`,
`${VAR:+alternate}` and `${VAR:?message}`. A backslash quotes the next
character. Expansion happens after XML parsing, so replacement text
containing `<` or `&` remains data. No shell is invoked.
