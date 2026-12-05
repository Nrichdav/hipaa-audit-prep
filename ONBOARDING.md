# Onboarding: what a clinic does, start to finish

## Target experience (about 30 minutes, no IT help)
1. **Install:** download, double-click the installer/app. No Python, no terminal, no config. (Packaged builds: see below.)
2. **Browser opens by itself** to a first-time page: practice name, state, your name, a login, one checkbox for the terms. That is all; the Security and Privacy Official default to the person setting up.
3. **Get started checklist** (also a card on the dashboard until finished):
   - paste the team list (`Name, Role` per line),
   - tick the vendor types they use (each becomes a Business Associate Agreement to-do),
   - enter how many of each device they have,
   - answer only the highest-impact risk questions first,
   - one-click "adopt policies with suggested values" (with an honesty checkbox),
   - record training dates and one backup test.
4. **Dashboard** now shows exactly what an auditor would look at first. Fix items; export the binder.

## What is built
Setup shortened; Get started page with bulk quick-add (team, vendors, devices); progress checklist on the dashboard; "most important questions first" view; policy fast-adopt with attestation (logged); launcher with per-user data folder, single-instance handling, and an admin Quit button; update packs (see UPDATE-PROCESS.md).

## Packaging (what remains, in order)
1. **Windows .exe (most dental offices):** `.github/workflows/build.yml` builds it with PyInstaller on a tag push. **Untested**: run it on a throwaway tag and try the result on a clean Windows PC.
2. **Code signing:** an unsigned .exe shows "Windows protected your PC" (SmartScreen). Buy a code-signing certificate (organization-validated, a few hundred dollars a year) and sign the file, or onboarding will stall at step 1. Requires your legal entity.
3. **Installer wrapper** (Inno Setup or similar): Start-menu and desktop shortcut, uninstaller that leaves the data folder alone.
4. **Auto-start / always-on PC:** for multi-computer offices, one PC runs the app and others open its address (the `--lan` HTTPS mode, with the self-signed certificate warning). Needs a simple in-app "share with other computers" switch and a certificate walkthrough.
5. **Backups made easy:** a one-click "Back up now" that zips `data/` (database and key together) to a chosen folder or USB drive, plus a reminder. Today clinics must copy the folder themselves; this is the biggest remaining risk to a non-technical user.
6. **Import:** CSV import for staff/devices from their existing lists.

## Where data lives (packaged builds)
Windows `%APPDATA%\HIPAA-Audit-Prep`, macOS `~/Library/Application Support/HIPAA-Audit-Prep`, Linux `~/.local/share/HIPAA-Audit-Prep`. Uninstalling the program does not delete it; reinstalling picks it up.

## Legal reminders for onboarding
- The setup checkbox and `/terms` page record acceptance of the license. Keep wording consistent with LICENSE.txt.
- Never ask a clinic to send you their database or screenshots containing patient data (LICENSE.txt section 5).
- Do not promise "compliant in 30 minutes". Say "organized and audit-ready records in about 30 minutes".
