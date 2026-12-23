---
title: "One hardware token is one record, whoever made it"
kind: security
issue: 3146
pr: 3152
backport: "1.2.x"
---

A security key that was not made by Yubico, registered with enterprise
attestation, was filed in the hardware token register under its model instead
of its maker. The same device's one-time code secret, imported from a seed
file, was filed separately, so reporting one record lost left the other's
credentials usable. The maker is now read from the attestation certificate,
and a credential joins the record its device already has. Two records join
only where their makers' names are the same without the legal form ("Inc.",
"Co., Ltd."), or where they name one model and their makers do not disagree.

**Reporting a device lost now covers every record of it**, including records
filed separately before this release where they name the same maker or model.

**Some devices still have two records, and each must be reported lost.** A
seed file names no model, so its record joins only by the maker's name. If the
file says "Example" and the device's certificate says "Example Technologies
Co., Ltd.", those are two names, and the two records stay apart. So does a
record filed under a model before this release. Nothing says so when one of
them is reported: look the serial number up in the console's hardware token
list, which shows every record that has it.

**An access policy that names a vendor may need a second value.** A new key
that is not Yubico's is filed as `<maker>/<serial>` where it was
`aaguid:<aaguid>/<serial>`, so a policy that matches the hardware token
vendor `aaguid:...` does not match tokens registered from now on. Add the
maker's name as the console shows it. Existing records keep their keys.

Two servers that add a credential to one token at the same moment both keep
it. The later write used to replace the other. A credential added at the
moment the token is reported lost is retired a few minutes later, or by
reporting the token again, which now retries anything that was not retired.
