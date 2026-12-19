---
title: "The user portal has a self-service page"
kind: added
issue: 1395
pr: 2954
---

A realm that turns self-service on now gives a signed-in person a page
for it in the user portal: **Self-service** under *Your account*
(`/portal/self-service`). It shows a part for each self-service switch
that is on: the profile attributes the person may change, how they sign
in, their linked providers and the ones they can connect, their sign-on
sessions, a download of their data, a marketing withdrawal and the
deletion request. The page is in the column only while
`selfService.enabled` is on, and `portalPages.selfService` hides it like
any other portal page.

The page is drawn from a new operation, `GET /account-api/self-service`,
which a custom application can call the same way.
`POST /account-api/self-service/export` answers the export as a file. A
deletion request's answer now carries `signedOut: true`, and the portal
signs the browser out. See
[Self-registration](self-registration.md#the-hosted-self-service-page).
