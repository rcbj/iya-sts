---
title: "The reputation list no longer marks sign-ins from private networks"
kind: fixed
issue: 3003
---

FireHOL's level 1 list, which the risk datasets page suggests for IP
reputation, includes the bogons, among them 10.0.0.0/8, 172.16.0.0/12 and
192.168.0.0/16. With the default settings, every sign-in from a corporate
network, a VPN or a container network therefore scored as a bad-reputation
address, and in product mode a person's first sign-in could be refused. The
reputation list is now never counted for a loopback, private, link-local or
reserved address, whatever `risk.listsMatchSpecialPurpose` says, and the
assessment records it as set aside. That setting still governs the Tor and
operator deny lists.
