# Code of Conduct

## Our Pledge

We as members, contributors, maintainers, and operators of **Cyber Wallfacer**
("the Project") pledge to make participation in this Project a harassment-free
experience for everyone, regardless of age, body size, visible or invisible
disability, ethnicity, sex characteristics, gender identity and expression,
level of experience, education, socio-economic status, nationality, personal
appearance, race, caste, color, religion, or sexual identity and orientation.

We pledge to act and interact in ways that contribute to an open, welcoming,
diverse, inclusive, and healthy community, because the Project's value depends
on defenders of very different backgrounds being able to review, reproduce, and
challenge each other's findings without friction.

This document is adapted from the
[Contributor Covenant](https://www.contributor-covenant.org), version 2.1, with
Project-specific additions for dual-use security research. Where the two differ,
the sections below apply.

## Our Standards

Examples of behavior that contributes to a positive environment:

- Demonstrating empathy and kindness toward other people.
- Being respectful of differing opinions, viewpoints, and experiences.
- Giving and gracefully accepting constructive technical feedback, including
  feedback that rejects a proposed finding for lack of evidence.
- Accepting responsibility, apologizing to those affected by our mistakes, and
  learning from the experience.
- Focusing on what is best for the overall community and for the defensive
  security community at large.
- Remembering that this is a security research tool operated by blue teams:
  offensive capability must always be exercised under explicit authorization.
- Publishing findings in a way that protects the operators and users of the
  affected systems, even when the technical content is uncomfortable.

## Unacceptable Behavior

Examples of unacceptable behavior include:

- The use of sexualized language or imagery, and sexual attention or advances
  of any kind.
- Trolling, insulting or derogatory comments, and personal or political attacks.
- Public or private harassment.
- Publishing others' private information, such as a physical or email address,
  without their explicit permission.
- Deliberate misdirection, fabrication, or the suppression of evidence in a
  finding, a benchmark result, or a closure claim. In this Project, an
  unsupported claim is treated as a code of conduct issue as well as a
  correctness issue.
- Submitting intentionally false vulnerability reports, or reports knowingly
  inflated to inflate a benchmark, detection-rate, or severity metric.
- Other conduct which could reasonably be considered inappropriate in a
  professional setting.

## Dual-Use and Research-Specific Responsibilities

Cyber Wallfacer is a blue-team-first, white-box defensive platform. Because its
capabilities include attack-path deduction, payload replay, and sandbox
verification, the following are part of this Code of Conduct rather than merely
technical guidance:

1. **Authorization is required.** Contributors MUST only exercise the Project's
   capabilities against systems they own, control, or have explicit, documented
   written permission to assess. Lab environments described in
   [docs/LAB_ENV_REPRODUCTION.md](./docs/LAB_ENV_REPRODUCTION.md) and the
   templates under `templates/` are the intended environment.
2. **No production targeting.** Active payload replay MUST stay inside isolated
   sandboxes with no internet egress, as required by the safety rules in
   [AGENTS.md](./AGENTS.md) and [SECURITY.md](./SECURITY.md). Discovering that a
   live production system is reachable and probing it anyway is a violation of
   this Code of Conduct.
3. **No weaponized derivatives.** Contributions that turn the Project into a
   scanner for third-party production estates without authorization are out of
   scope of acceptable use.
4. **Credential hygiene is a conduct obligation.** Committing real credentials,
   access keys, session tokens, `.env.local` contents, or harvested target data
   to the repository, an issue, a pull request, or a benchmark artifact is
   prohibited, regardless of intent.
5. **Responsible disclosure.** Reporting a vulnerability in this Project is done
   privately as described in [SECURITY.md](./SECURITY.md). Publishing a
   zero-day or an unpatched, publicly reachable issue as a pull request or
   issue is a violation of this Code of Conduct.

## Scope

This Code of Conduct applies within all Project spaces (the repository,
issues, pull requests, discussions, and any Project-run community channel), and
also applies when an individual is officially representing the Project in
public spaces. It further applies to technical contributions produced through
automated agents or coding assistants operating on behalf of a contributor:
an agent's output is the contributor's output.

Enforcement decisions are made by the Project maintainers. Maintainers are
expected to model the behavior described here, and are subject to this Code of
Conduct in the same way as any other participant.

## Reporting

Instances of abusive, harassing, or otherwise unacceptable behavior may be
reported privately to the maintainers by opening a
[GitHub Security Advisory](https://github.com/kentzjh-cmd/cyber-wallfacer/security/advisories/new)
with the title prefixed `Conduct`, or by e-mailing the maintainer at
`kentzjh@gmail.com` with the subject `[Conduct] report`. Please do not open a
public issue for a conduct report.

All reports will be reviewed promptly and fairly. The maintainers will respect
the privacy and security of the reporter of any incident. Maintainers who do
not follow or enforce this Code of Conduct in good faith may face temporary or
permanent repercussions as determined by the other maintainers.

## Enforcement Guidelines

Maintainers will follow these Community Impact Guidelines in determining the
consequences for any action they deem in violation of this Code of Conduct:

### 1. Correction

**Community Impact**: Use of inappropriate language or other behavior deemed
unprofessional or unwelcome in the community.

**Consequence**: A private, written warning from maintainers, providing
clarity around the nature of the violation and an explanation of why the
behavior was inappropriate. A public apology may be requested.

### 2. Warning

**Community Impact**: A violation through a single incident or series of
actions.

**Consequence**: A warning with consequences for continued behavior. No
interaction with the people involved, including unsolicited interaction with
those enforcing the Code of Conduct, for a specified period of time. This
includes avoiding interactions in community spaces as well as external channels
like social media. Violating these terms may lead to a temporary or permanent
ban.

### 3. Temporary Ban

**Community Impact**: A serious violation of community standards, including
sustained inappropriate behavior.

**Consequence**: A temporary ban from any sort of interaction or public
communication with the community for a specified period of time. Violating
these terms may lead to a permanent ban.

### 4. Permanent Ban

**Community Impact**: Demonstrating a pattern of violation of community
standards, including sustained inappropriate behavior, harassment of an
individual, or aggression toward or disparagement of classes of individuals.

**Consequence**: A permanent ban from any sort of public interaction within the
community.

## Attribution

This Code of Conduct is adapted from the
[Contributor Covenant](https://www.contributor-covenant.org), version 2.1,
available at
<https://www.contributor-covenant.org/version/2/1/code_of_conduct.html>.

Community Impact Guidelines were inspired by
[Mozilla's code of conduct enforcement ladder](https://github.com/mozilla/diversity).

For answers to common questions about this Code of Conduct, see the
[Contributor Covenant FAQ](https://www.contributor-covenant.org/faq). Translations
are available at
<https://www.contributor-covenant.org/translations>.
