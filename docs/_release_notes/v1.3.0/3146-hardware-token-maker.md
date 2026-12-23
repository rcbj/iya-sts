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
and a credential joins the record its device already has. Existing records
keep their keys. Records of one device that were already filed twice are not
merged: report each of them lost.
