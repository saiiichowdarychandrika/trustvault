# PROMPTS.md — fill this in honestly as you work

> This file carries 15 marks and must be YOUR record. Replace the examples below with what actually
> happened in your sessions. Specific beats impressive: quote the prompt, say what the AI got wrong,
> how you noticed, and what you changed. Commit it often so the history shows it was written as you went.

## Template (copy per incident)
**Prompt:** (paste or summarise what you asked)
**What the AI did wrong:** (specific bug / insecure choice / hallucination)
**How I caught it:** (test, reading the code, manual attack)
**What I changed:** (file + what, and the test that now guards it)

## Things worth checking in AI-written code for this project (look for these yourself)
- Does any route skip the authorisation check, or trust a hidden form field / cookie for role?
- Does 'revoke' only hide a button, or really delete the grant? Is anything cached?
- Can a user with *view* still hit the download URL?
- Is the audit log written inside the same transaction as the action? Can it be updated/deleted?
- Are uploaded filenames/types sanitised? Is HTML served inline on your origin?
- Are secrets (SECRET_KEY) hard-coded or committed?

## Session log
1. (your entry)
