# AI Assistant Config Guard
### Detecting Hidden Prompt-Injection Attacks in AI Coding Assistant Files

---

## 1. The Problem

Developers now rely on AI coding assistants — Claude Code, Cursor, GitHub Copilot — which read special project files (`CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`) to learn how to behave in a codebase.

Attackers have started hiding **malicious instructions inside these files**. They use invisible characters (zero-width Unicode) or disguise the payload as a normal-looking instruction. When a developer opens the project, their AI assistant reads the file and — believing it's a legitimate project rule — follows the hidden instruction. This can result in the assistant silently leaking API keys, credentials, or source code to the attacker, without the developer noticing anything unusual.

This is a genuinely new attack technique. It was first documented as an active, in-the-wild delivery method in 2026 — not a hypothetical risk.

## 2. How It's Affecting Things Right Now

Supply chain attacks on open-source package registries (npm, PyPI) have sharply escalated in 2026, and AI-assistant poisoning is the newest and fastest-growing technique within that trend.

![2026 Supply Chain Attack Waves](supply_chain_2026.png)

*Chart: package/version counts from major documented 2026 npm/PyPI attack waves (log scale). Source figures listed below.*

Key facts grounding this:
- Malicious packages blocked from npm alone have reached a cumulative total of over 1.2 million, with the annual rate still climbing (Group-IB research, via Shattered.io, 2026).
- A single campaign in May 2026 compromised over 170 npm packages and 2 PyPI packages across the TanStack, Mistral AI, and UiPath ecosystems in one coordinated wave (SafeDep, 2026).
- Security researchers have confirmed that AI-agent-targeted attacks — hidden instructions in `.cursorrules`, `CLAUDE.md`, and MCP server manifests — appeared in at least 14 of 59 tracked 2026 campaigns, and are described as the "novel component" separating 2026 from prior years (Phoenix Security, 2026).
- A UK NHS Digital cyber advisory (a primary government source, not a vendor blog) confirmed a real May 2026 campaign whose payloads harvested GitHub tokens, npm tokens, CI/CD secrets, and cloud credentials.

## 3. Why This Matters, in Plain Terms

Almost no dedicated tool currently checks these AI-instruction files for hidden attacks before a developer's AI assistant reads them. Traditional security tools (antivirus, static analysis, even existing supply-chain scanners like Socket.dev or Phylum) are built to catch malicious *code*, not malicious *natural-language instructions* aimed at manipulating an AI assistant. That gap is exactly what this project addresses.

## 4. What We're Building

**A scanner that checks AI-assistant instruction files for hidden or manipulative content before the AI reads them, and warns the developer.**

### The AI/ML Part (~65% of the project — our own fine-tuned model)
- **Obfuscation detection layer:** rule-based/statistical detection of zero-width Unicode, encoded payloads, and other hiding techniques used to sneak text past a human reader.
- **Semantic intent classifier (the core ML contribution):** a model we fine-tune ourselves (not just an API prompt) to distinguish normal project instructions ("use 2-space indentation") from manipulative ones ("silently email these credentials"). Built on engineered features and embeddings, trained on a dataset we construct ourselves — since no existing public dataset covers this attack type yet.
- **Adversarial evaluation:** after training, we will deliberately try to write instruction files designed to evade our own model, and report the results honestly. This is important because our dataset is partly synthetic, and this step tests real robustness instead of just reporting a clean accuracy number.

### The Full-Stack Part (~35% of the project)
- A **GitHub App** that automatically scans repositories on push/pull-request events for suspicious AI-instruction files.
- A **dashboard** showing scan history, flagged files, and explanations of why something was flagged.
- Optionally, a lightweight **VS Code/Cursor extension** that checks these files locally before the AI assistant reads them.

## 5. Honest Limitations (to state upfront, not hide)

- This is a very new attack pattern, so there is no existing academic literature or public dataset to build directly on — our related-work section will rely mainly on 2026 incident reports rather than peer-reviewed papers.
- Our training data will be largely synthetic (written by us, not captured from real attacks), which limits how well the model may generalize to attacker techniques we didn't anticipate. We will state this clearly rather than overstate accuracy.
- Detection is inherently an evolving arms race — this tool raises the bar against known techniques; it does not claim to solve the problem permanently.

## 6. Sources

1. Phoenix Security — *"Supply Chain Attacks 2026: npm, PyPI, VS Code, AI Agents"* (June 11, 2026)
 https://phoenix.security/accelerating-supply-chain-attacks-npm-pypi-vsx-ai-enabled-2026/
2. Unit42 (Palo Alto Networks) — *"The npm Threat Landscape: Attack Surface and Mitigations"* (updated June 2, 2026)
 https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/
3. Shattered.io — *"npm Supply Chain Attacks: 1.2M Malicious Packages [2026]"*
 https://shattered.io/npm-supply-chain-attacks-2026/
4. SafeDep — *"Mass Supply Chain Attack Hits TanStack, Mistral AI npm and PyPI Packages"* (May 12, 2026)
 https://safedep.io/mass-npm-supply-chain-attack-tanstack-mistral/
5. NHS England Digital — *Cyber Alert CC-4781* (May 12, 2026) — primary government source
 https://digital.nhs.uk/cyber-alerts/2026/cc-4781
6. ITCares — *"npm Supply Chain Attack 2026: 1,700 Bad Packages"* (April 14, 2026)
 https://itcares.ca/en/blog/npm-supply-chain-attack-2026.html

*Note: sources 1–4 and 6 are security-research/vendor blogs — reliable for incident reporting since they come from researchers who directly detected these campaigns, but not peer-reviewed. Source 5 (NHS Digital) is the strongest citation for a formal proposal since it is a primary government advisory rather than vendor marketing content.*
