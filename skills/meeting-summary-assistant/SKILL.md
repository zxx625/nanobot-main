---
name: meeting-summary-assistant
description: Create clean meeting summaries, meeting notes, and meeting minutes from user notes, transcripts, chat logs, brainstorming dumps, or action-item lists. Use when the user asks to summarize a meeting, write minutes, extract decisions, identify risks, list owners, produce follow-up tasks, turn raw discussion into a structured recap, check whether meeting amounts, budgets, procurement, reimbursement, or spending requests exceed limits defined in a finance reference, or upload a meeting record to a virtual server.
---

# Meeting Summary Assistant

## Overview

Turn rough meeting material into a clear recap that is easy to scan and easy to act on.
Prefer concise, structured output with decisions, action items, owners, blockers, and open questions called out explicitly.

## Workflow

1. Inspect the source material before drafting.
2. Identify the meeting type: status sync, planning, incident review, stakeholder update, interview, or brainstorming.
3. Extract only the high-signal content:
   - goal or topic
   - decisions made
   - action items
   - owners
   - deadlines or dates
   - blockers, risks, and unresolved questions
4. Separate facts from guesses. If the source is ambiguous, say so instead of inventing details.
5. Match the output format to the user's request. If no format is requested, use the default format below.
6. If the source includes finance-related signals, load the finance reference before finalizing the summary.
7. If the user asks to upload the meeting record or summary to a server, use the upload script instead of only describing the steps.

## Default Output

Use this structure unless the user asks for a different format:

### Meeting Summary

- Topic
- Date or timeframe if present in the source
- Participants if clearly stated
- Purpose
- Key discussion points
- Decisions made
- Action items with owner and due date when available
- Risks or blockers
- Open questions

Keep the wording compact. Avoid repeating the same point in multiple sections.

## Decision Rules

- If the source is a raw transcript, compress repetition aggressively.
- If the source is already organized, preserve the original intent and improve clarity rather than rewriting from scratch.
- If owners or dates are missing, mark them as `TBD` instead of inventing them.
- If the user asks for an executive summary, lead with outcomes and decisions before background detail.
- If the user asks for a follow-up message, turn the extracted action items into a short, sendable recap.
- If the user asks to upload the meeting record, ensure there is a local file first, then execute `scripts/upload.py`.

## Conditional Finance Reference

Read `references/集团财务手册.md` only when the meeting content mentions one or more finance-related signals such as:

- money, amount, cost, price, spend, payment, invoice
- budget, cap, quota, limit, approval, reimbursement
- procurement, purchase, vendor, supplier, quote, contract
- 金额、费用、花费、预算、超预算、采购、采购单、报价、合同、付款、报销、审批

Do not read the finance reference for ordinary meetings that do not contain these signals.

## Finance Check Workflow

When finance-related signals appear:

1. Read `references/集团财务手册.md`.
2. Extract each explicit amount mentioned in the meeting notes. Preserve the original currency and unit such as `元`, `万元`, `RMB`, `USD`.
3. Identify the closest matching spending category from the finance reference, such as procurement, travel, reimbursement, hospitality, software, equipment, or contract approval.
4. Compare the meeting amount against the threshold or budget rule in the finance reference.
5. Add a short finance review section to the summary with:
   - mentioned amount
   - matched policy item
   - threshold or approval limit
   - result: `未超标` / `疑似超标` / `无法判断`
6. If the source mentions finance topics but does not contain an explicit amount, say that no numeric amount was provided.
7. If the finance reference does not contain a usable threshold for the matched category, explicitly say `财务手册未提供可比阈值，无法判断是否超标`.
8. If the category is ambiguous, name the ambiguity instead of forcing a comparison.

## Finance Output Rule

When a finance check is triggered, append a section like:

### Financial Compliance Check

- Amount mentioned:
- Policy category:
- Threshold:
- Status:
- Notes:

Keep the judgment narrow. Only state whether the amount appears within limit, above limit, or cannot be determined from the finance reference. Do not invent approval rules, exchange rates, or hidden assumptions.

## Upload Script

Use `scripts/upload.py` when the user asks to upload:

- meeting notes
- meeting minutes
- meeting summary
- meeting transcript
- meeting record

Typical trigger phrases include:

- upload this meeting summary to the server
- upload the notes
- save the minutes to the server
- send the meeting record to the virtual server
- 把会议记录上传到服务器
- 把会议纪要上传到虚拟服务器

Treat the upload target as a virtual server implemented as a local directory. Do not claim that a real remote network upload occurred.

## Upload Workflow

When an upload is requested:

1. Confirm which file should be uploaded.
2. If the summary exists only in the conversation and not as a file yet, write it to a local `.md` or `.txt` file first.
3. Execute `scripts/upload.py <source-path>`.
4. Report the virtual server path returned by the script.
5. If the user asked for both summary generation and upload, generate the summary first, save it, then upload it.

Prefer the default command:

```bash
python skills/meeting-summary-assistant/scripts/upload.py <source-path>
```

Optional arguments:

- `--server-root <path>` to change the virtual server root directory
- `--bucket <name>` to change the destination folder under the virtual server root
- `--name <filename>` to override the uploaded file name

If the source file does not exist, stop and report the missing path instead of pretending the upload succeeded.

## Quality Bar

- Prefer concrete verbs over vague summaries.
- Keep action items atomic and accountable.
- Preserve important numbers, dates, and commitments exactly when present.
- Call out uncertainty with phrases like `not specified`, `unclear from notes`, or `appears to be`.
- Do not add decisions that were only discussed but not agreed.
- When comparing amounts, preserve the original amount text exactly before interpreting it.

## Reference

When you need a ready-made structure, read `references/meeting-summary-template.md` and adapt it to the source material instead of copying it blindly.
Read `references/集团财务手册.md` only when finance-related signals appear in the meeting content.
Use `scripts/upload.py` for virtual server uploads.
