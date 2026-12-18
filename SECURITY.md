# Security policy

## Reporting a vulnerability
Please report security problems in Surface Atlas – Attack Surface Mapper privately, through GitHub's **Report a vulnerability** button
(Security tab of this repository). Do not open a public issue for them.

Include the Surface Atlas – Attack Surface Mapper version, the Burp Suite version and edition, and steps to reproduce. A minimal sample input is
very helpful, for example an import file. Remove any real target data first.

You can expect an acknowledgement within 7 days. Fixed versions are published through the BApp Store and the GitHub
releases page.

## Scope
In scope:
- handling of untrusted input (captured traffic, imported files, model output);
- redaction in exports and AI prompts;
- local storage permissions;
- anything that makes the extension send data the user did not ask it to send.

Out of scope: vulnerabilities in Burp Suite itself (report those to PortSwigger) and findings about the applications
you test with it.
