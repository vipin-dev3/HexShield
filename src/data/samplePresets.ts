import { SamplePreset } from '../types/threat';

export const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: 'clean-order-update',
    label: 'Legitimate Order Update',
    badge: 'Clean',
    channel: 'sms',
    sender: 'NORTHWIND',
    text: 'Northwind Store: Your order #NW-84920 has shipped via BlueDart and is scheduled for delivery tomorrow between 2:00 PM and 5:00 PM. Track inside the Northwind app or reply STOP to opt out.',
    expectedTone: 'clean',
  },
  {
    id: 'smishing-customs-parcel',
    label: 'Fake Parcel / Customs Smishing',
    badge: 'Smishing',
    channel: 'sms',
    sender: '+44-7700-900412',
    text: 'USPS-POSTAL NOTICE: Your parcel #US99412 is held at customs due to unpaid $2.95 clearance fee. Confirm your address within 12 hours or package will be returned: http://usps-redelivery-fee.top/track?id=99412',
    expectedTone: 'threat',
  },
  {
    id: 'phishing-bank-suspension',
    label: 'Urgent Bank Suspension Phish',
    badge: 'Phishing',
    channel: 'email',
    sender: 'security-alert@chase-verify-support.xyz',
    subject: 'ACTION REQUIRED: Unusual Sign-In Detected - Account Suspended',
    rawHeaders: `From: "Chase Security" <security-alert@chase-verify-support.xyz>
Reply-To: "Verification Desk" <collect-creds@mail-drop.top>
Return-Path: <bounce@mailer-relay.xyz>
Authentication-Results: mx.example.com; spf=fail (sender IP unauthorized); dkim=fail; dmarc=fail
Received: from unknown-relay (198.51.100.77) by mx.example.com
Received: from internal-node by unknown-relay`,
    text: 'FINAL WARNING: We detected unauthorized wire activity on your Chase checking account. Your online access has been temporarily suspended. Verify your identity, SSN, and 6-digit OTP immediately within 24 hours to avoid permanent closure: https://login.chase-security-verify.xyz/auth/session-restore',
    expectedTone: 'threat',
  },
  {
    id: 'lookalike-punycode-url',
    label: 'Lookalike Punycode & Homoglyph URL',
    badge: 'Lookalike URL',
    channel: 'url',
    text: 'https://login.account-verify.xn--pple-43d.com/secure/signin?urgent=true&redirect=wallet-confirm',
    expectedTone: 'threat',
  },
  {
    id: 'suspicious-promo-sms',
    label: 'Borderline Promo / Shortlink',
    badge: 'Suspicious',
    channel: 'sms',
    sender: 'VIP-DEALS',
    text: 'Flash offer! Claim your $50 loyalty voucher before midnight tonight. Limited spots available: https://bit.ly/3xVipClaim',
    expectedTone: 'suspicious',
  },
  {
    id: 'clean-security-digest',
    label: 'Legitimate Workspace Alert',
    badge: 'Clean',
    channel: 'email',
    sender: 'noreply@github.com',
    subject: 'Your weekly Dependabot security digest',
    rawHeaders: `From: "GitHub" <noreply@github.com>
Return-Path: <noreply@github.com>
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Received: from out-smtp.github.com by mx.example.com`,
    text: 'Hello team, Dependabot opened 2 maintenance pull requests in your repository this week. Review dependency release notes directly from your GitHub repository Security tab when convenient.',
    expectedTone: 'clean',
  },
];

export const BATCH_SAMPLE_TEXT = `Northwind Store: Your order #NW-84920 has shipped and arrives Thursday at 3 PM.
URGENT: Your bank account is locked! Verify your PIN and OTP immediately at http://198.51.100.42/secure-login
DHL Express: Customs fee ($3.10) pending for parcel #8821. Pay now to avoid return: https://dhl-parcel-clear.click/pay
Team standup moved to 10:30 AM in Room 4B. Please bring sprint notes.
CONGRATULATIONS!! You won a FREE $1,000 Amazon Gift Card! Click http://bit.ly/claim-prize-99 to claim NOW!
https://login.microsoftonline.auth-checkpoint.tk/oauth2/verify-credentials
Reminder: Your dental appointment with Dr. Patel is confirmed for Monday at 9:15 AM.`;

export const SAMPLE_EML_FILE = `From: "Microsoft 365 Security" <alert@microsoft-auth-notice.xyz>
Reply-To: <harvest-inbox@proton-verify.top>
Return-Path: <bounce-991@smtp-relay.xyz>
Subject: Urgent: Mailbox Password Expires Today
Date: Sat, 12 Dec 2026 09:15:00 +0000
Message-ID: <9928174.spoof@microsoft-auth-notice.xyz>
Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail
Received: from relay99.xyz (203.0.113.88) by mx.corp.local
Content-Type: text/plain; charset="UTF-8"

ACTION REQUIRED: Your corporate Microsoft 365 password expires within 12 hours.
Verify your identity and 6-digit OTP immediately to avoid account lock:
https://login.microsoftonline.auth-checkpoint.tk/oauth2/verify-credentials`;
