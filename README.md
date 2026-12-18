# 🔴 ThreatLens

### See the Threat. Stop the Risk.

**ThreatLens** is an AI-powered cybersecurity and threat intelligence
platform designed to help users identify potential online threats,
analyze suspicious URLs, detect phishing attempts, and improve their
digital security.

Combining **VirusTotal API v3** for multi-engine threat intelligence and
**Google Gemini AI** for intelligent threat analysis, ThreatLens
provides an accessible cybersecurity experience through a modern web
dashboard.

🌐 **Live Demo:** https://threat-lens-psi.vercel.app/\
💻 **Repository:** https://github.com/arjya-das/ThreatLens

------------------------------------------------------------------------

## 🚀 Features

### 🛡️ Security Dashboard

-   Centralized cybersecurity monitoring.
-   Security statistics and scan summaries.
-   Threat detection overview.
-   Recent security activities.

### 🔗 Phishing URL Scanner

-   Integrates VirusTotal API v3.
-   Analyzes suspicious URLs.
-   Retrieves multi-engine detection reports.
-   Identifies malicious and suspicious indicators.
-   Provides security assessments.

### 📁 File Security Scanner

-   File hash generation and analysis.
-   SHA-256 fingerprinting.
-   VirusTotal file reputation lookup.
-   Malware detection statistics.

### 🌐 Domain Reputation Checker

-   Checks domain reputation.
-   Retrieves threat intelligence.
-   Displays malicious and suspicious detection statistics.

### 📡 IP Reputation Checker

-   Analyzes IPv4 and IPv6 addresses.
-   Retrieves IP reputation information.
-   Displays available threat intelligence.

### 🤖 AI Scam Detector

-   Powered by Google Gemini.
-   Analyzes suspicious SMS messages and emails.
-   Identifies potential phishing and social engineering indicators.
-   Provides risk assessments and safety recommendations.

### 🔐 Password Security Analyzer

-   Evaluates password strength.
-   Identifies common password weaknesses.
-   Provides recommendations for stronger passwords.

### 💬 AI Cybersecurity Assistant

-   Interactive AI-powered assistant.
-   Answers cybersecurity questions.
-   Explains common cyber threats.
-   Provides practical security recommendations.

### 📊 Scan History

-   Maintains records of security scans.
-   Displays previous scan results.
-   Helps users review threat assessments.

------------------------------------------------------------------------

## 🧰 Technology Stack

  Category               Technology
  ---------------------- -----------------------------
  Frontend               React.js
  Programming Language   TypeScript / JavaScript
  Build Tool             Vite
  Styling                Tailwind CSS
  Icons                  Lucide React
  AI Engine              Google Gemini API
  Threat Intelligence    VirusTotal API v3
  Database               Supabase
  Backend / Deployment   Vercel Serverless Functions
  Version Control        Git & GitHub
  Hosting                Vercel

------------------------------------------------------------------------

## 🏗️ System Architecture

ThreatLens uses a client-server architecture. The frontend communicates
with server-side API routes, which securely coordinate requests to
external services and the database.

``` text
                  USER
                    |
                    v
           THREATLENS WEB APP
             (React + Vite)
                    |
                    v
             BACKEND API
          (Vercel Serverless)
                    |
          +---------+---------+
          |         |         |
          v         v         v
      VirusTotal  Gemini   Supabase
         API       API     Database
          |         |         |
          +---------+---------+
                    |
                    v
             ANALYSIS RESULTS
                    |
                    v
              USER DASHBOARD
```

-   **Frontend:** Provides the user interface and cybersecurity tools.
-   **Backend:** Handles API requests, validation, and secure
    communication.
-   **VirusTotal:** Provides multi-engine threat intelligence.
-   **Gemini:** Provides AI-powered analysis and explanations.
-   **Supabase:** Stores scan history and application data.

------------------------------------------------------------------------

## ⚙️ Installation & Setup

### Prerequisites

-   Node.js (LTS version)
-   npm
-   Git

### 1. Clone the repository

``` bash
git clone https://github.com/arjya-das/ThreatLens.git
```

### 2. Navigate to the project

``` bash
cd ThreatLens
```

### 3. Install dependencies

``` bash
npm install
```

### 4. Configure environment variables

Create a `.env` file in the project root and add the variables required
by your backend implementation. For example:

``` env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
GEMINI_API_KEY=your_gemini_api_key
SUPABASE_URL=your_supabase_project_url
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key
```

Use only the variables required by the actual implementation. Variable
names must match the names read by your backend.

**Security notice:** - Never commit your `.env` file. - Never expose
private API keys in frontend code. - Keep Supabase service-role
credentials exclusively on the server. - Use `.env.example` to document
required variables without including real credentials.

### 5. Start the development server

``` bash
npm run dev
```

Open the local URL displayed in your terminal.

------------------------------------------------------------------------

## 🔑 API Integrations

### VirusTotal API v3

ThreatLens uses VirusTotal for threat intelligence and reputation
analysis.

Documentation: https://docs.virustotal.com/reference/overview

Potential capabilities include: - URL scanning and reputation lookup. -
File hash reputation lookup. - File analysis. - Domain reputation. - IP
address reputation.

### Google Gemini API

Gemini powers AI-based cybersecurity analysis features.

Documentation: https://ai.google.dev/gemini-api/docs

Potential capabilities include: - Scam message analysis. - Phishing
content identification. - Natural-language threat explanations. -
Cybersecurity assistance.

### Supabase

Supabase provides database services for application data and scan
history.

Documentation: https://supabase.com/docs

------------------------------------------------------------------------

## 🚀 Deployment

ThreatLens is deployed using Vercel.

**Live application:** https://threat-lens-psi.vercel.app/

### Deploy your own instance

1.  Fork or clone this repository.
2.  Import the repository into Vercel.
3.  In **Project Settings → Environment Variables**, add:

    - `VIRUSTOTAL_API_KEY` — your VirusTotal API key
    - `GEMINI_API_KEY` — your Google Gemini API key

    Use these exact names; the server reads them from `process.env` and
    never exposes them to the browser. Enable the variables for the
    environments you deploy (Production, Preview, and/or Development),
    then redeploy after adding or changing them.
4.  Keep Vercel's detected **Vite** framework and the repository's
    `vercel.json` build settings (`npm run build`, output directory
    `dist`).
5.  Deploy. The `api/[...path].ts` function forwards `/api/*` requests
    to the existing Express routes.

Vercel's function request-body limit is lower than the backend's
32 MB VirusTotal upload limit, so large file uploads may be rejected
before they reach the app. Other VirusTotal and Gemini API routes use the
same server-side keys and configuration as local deployment.

------------------------------------------------------------------------

## 🔒 Security Considerations

ThreatLens is designed with security-conscious practices in mind:

-   Server-side API key management.
-   Input validation and sanitization.
-   Secure API communication.
-   Separation of frontend and backend responsibilities.
-   Threat intelligence-based analysis.
-   Controlled access to database credentials.

**Important limitations:** - A clean VirusTotal report does not
guarantee that a URL or file is safe. - AI-generated assessments are
advisory and may contain errors. - VirusTotal API availability and
request limits depend on the subscription plan. - Users should avoid
submitting confidential files or private URLs to external scanning
services without understanding the applicable data-sharing policies.

------------------------------------------------------------------------

## 🎯 Project Objectives

1.  Make cybersecurity tools accessible through a unified platform.
2.  Simplify the identification of suspicious URLs and digital threats.
3.  Integrate real-world threat intelligence.
4.  Use AI to make cybersecurity analysis easier to understand.
5.  Promote cybersecurity awareness and safer internet practices.

------------------------------------------------------------------------

## 🔮 Future Enhancements

-   Real-time threat monitoring.
-   Advanced phishing email header analysis.
-   Automated security reports in PDF format.
-   Enhanced threat visualization.
-   User authentication and account management.
-   Additional threat intelligence integrations.
-   Browser extension for suspicious URL detection.

------------------------------------------------------------------------

## 👨‍💻 Developer

**Arjya Das**\
B.Tech in Computer Science and Engineering\
Netaji Subhash Engineering College, Kolkata

-   **University Roll Number:** 10900125278
-   **Academic Details:** 2nd Year \| 3rd Semester \| Section D
-   **Trainer/Mentor:** Anubhab Paul
-   **Organizing Body:** NSEC Training and Placement Centre

------------------------------------------------------------------------

## 📂 Project Links

-   **GitHub:** https://github.com/arjya-das/ThreatLens
-   **Live Application:** https://threat-lens-psi.vercel.app/

------------------------------------------------------------------------

## 📜 Disclaimer

ThreatLens is an educational cybersecurity project developed for threat
awareness and defensive security analysis.

The platform is not a substitute for professional security audits,
endpoint protection, or enterprise security monitoring solutions.
Security assessments should be interpreted with appropriate caution.

------------------------------------------------------------------------

```{=html}
<p align="center">
```
`<b>`{=html}ThreatLens --- See the Threat. Stop the Risk.
🔴`</b>`{=html}`<br/>`{=html} Built with ❤️ for a safer digital world.
```{=html}
</p>
```
