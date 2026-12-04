---
title: Help translate ClamUI
description: ClamUI translations now run on Hosted Weblate. You can translate in the browser, without Git or gettext tools.
date: 2026-12-04
draft: true
authors: pdzly
cover:
  alt: "ClamUI logo next to a globe surrounded by greetings in several languages"
  image: ../../../assets/blog/help-translate.svg
tags:
  - translation
  - community
excerpt: ClamUI's translations moved to Hosted Weblate. If you speak another language, you can now help in the browser, a few strings at a time, without setting up anything locally.
---

ClamUI ships in ten languages today: English, German, Spanish, French, Hungarian, Italian, Norwegian Bokmål, Brazilian Portuguese, Vietnamese and Simplified Chinese. Until now, improving one of them meant cloning the repository, installing gettext and editing `.po` files by hand. That kept a lot of people out who would have been happy to fix a clumsy sentence.

So translations now run on [Hosted Weblate](https://hosted.weblate.org/engage/clamui/), which hosts open source projects free of charge.

## How it works

1. Open [ClamUI on Weblate](https://hosted.weblate.org/engage/clamui/) and sign in. You can create an account or use an existing one, such as GitHub.
2. Pick your language. Weblate shows which strings are missing or need a review.
3. Translate in the browser. Each string shows its source text, where it is used, and any note we left for translators.
4. Weblate checks your work: placeholders like `{count}`, plural forms, and markup must stay intact.
5. Your changes are collected into a pull request on GitHub. After the checks pass, they ship with the next release.

You do not need to translate everything at once. Fixing ten strings in your language helps.

## A new language

If your language is missing, use **Start new translation** on the project page. A language becomes selectable in ClamUI once every string is translated, so a new language can grow over a few weeks until it is complete.

## A few rules

- Keep **ClamUI**, command names and settings keys as they are.
- Keep placeholders such as `{count}` and `%s`, and markup such as `<b>`, exactly as in the source.
- Use the punctuation and quotation marks that are normal in your language.
- Use the same translation for a label everywhere it appears.

The full list is in the [translation guide](/docs/contributing/translating/). It also covers the manual workflow, if you prefer to work with `.po` files directly.

## Credits

The About dialog lists contributors from the [`AUTHORS`](https://github.com/linx-systems/clamui/blob/master/AUTHORS) file. If you want to be listed, open an issue or a pull request that adds your name.

Questions about a string or a term? Ask in [GitHub Issues](https://github.com/linx-systems/clamui/issues) or on the [Linx Systems Discord](https://discord.gg/TT4zvgksZC).
