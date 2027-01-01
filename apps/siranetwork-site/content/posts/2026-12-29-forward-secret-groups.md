---
title: "How Forward-Secret Group Chats Protect Local Reporters"
tag: "Privacy"
date: "2026-12-29"
summary: "Group rooms rotate encryption keys automatically and hide group identifiers so relays cannot map who talks to whom."
---

Traditional messaging relays see who talks to whom and when. SiON Core wraps encrypted group rooms inside rotating keys and blinded routing tags, so even if a device or relay is inspected later, past conversations remain sealed.

Each member can rotate their leaf key at any time, healing the group immediately after a suspected device compromise.
