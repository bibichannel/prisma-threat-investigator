# Glossary

| Term | Meaning |
| --- | --- |
| **SLS** | Strata Logging Service (formerly Cortex Data Lake), where Prisma Access stores its logs. The tool imports its CSV/XLSX exports. |
| **Tenant** | One Prisma Access environment (for example one region). Every case, statistic and report belongs to one tenant. |
| **Log** | One threat log row from SLS. |
| **Case** | All logs of one entity + one threat category + one threat signature, over all time. The unit of investigation. |
| **Entity** | Who or what a case is about: the source user, the source IP when there is no user, or `Internet → <target>` for inbound traffic. |
| **Inbound** | Traffic from the internet (From Zone `untrust`) toward an internal system. |
| **Allowed / blocked** | Allowed means action `alert` or `allow`: the traffic went through. Anything else (`reset-both`, `drop`, `sinkhole`, `block-url`...) is blocked. |
| **Sinkhole** | DNS Security answers a malicious query with a fake address, so the host cannot reach the domain. The host still tried, which is why a sinkholed malware query is P1. |
| **Tier** | P1 act now, P2 review, P3 statistics only. See [How logs become cases](#docs/triage-rules). |
| **Score** | 1-99, orders cases within a tier. P1 is 70-99, P2 40-69, P3 1-39. |
| **Reason** | The sentence that explains a case's tier. |
| **Linked escalation** | Raising a case because the same indicator was blocked in another case but allowed here (or the other way round). |
| **Verdict** | The final status of a case: TP resolved, Benign, False positive or Risk accepted. See [How to close a case](#docs/closing/how-to-close-a-case). |
| **TP / FP** | True positive (a real threat) / false positive (the detection was wrong). |
| **Benign** | The detection was right and the activity happened, but it is expected and authorised (a scanner, a pentest, a sanctioned tool). Also called a benign true positive. |
| **Finding** | Cases of a report month (P1, P2, and P3 with High or Critical events) that share a cause (one device, one domain, one policy gap), reported as one item with its actions. See [Reports](#docs/insights-reports/reports). |
| **Follow-up action** | The one-word next step for an indicator of a case: Block, Clean host, Investigate, Further review, Tune policy or No action. See [Follow-up actions](#docs/closing/follow-up-actions). |
| **Look-alike** | An open case that shares two or more signals with a closed one: offered for closing when that case was a false positive or benign, flagged when it was a confirmed threat. |
| **Recurring** | A TP resolved case that received new logs after its verdict. |
| **IOC / indicator** | Indicator of compromise: an IP, domain, URL or file hash linked to a threat. |
| **Enrichment** | Looking an indicator up in threat-intel sources. See [Enrichment](#docs/enrichment). |
| **Allowlist rule** | A combination of at least two signals that marks matching logs as harmless and closes cases fully explained by it. |
| **AI proposal** | What an AI investigation of a case ends with: a verdict, the reasons, sources and follow-up actions. It changes nothing until you accept it. See [Investigate with AI](#docs/ai-investigation). |
| **Alias** | The stable stand-in for a name or internal address (such as `user-3fa2c1`) in anonymised files and in what the AI is sent. See [Data and privacy](#docs/data). |
| **Policy gap** | A pattern in the logs that points at a security policy to tighten (G1-G7). See [Policy gaps](#docs/policy-gaps). |
| **Prisma Access location** | The Prisma Access site that processed the traffic (Mobile Users, Remote Networks, Service Connections). |
| **MITRE ATT&CK** | The public catalogue of attacker techniques. Each threat category maps to one technique, for example `dns-c2` → T1071.004. |
| **Median time to verdict** | Median hours from the moment a case was opened (its first import) to its first verdict, for the cases that started in that month. |
| **Playbook** | Suggested investigation steps for a kind of case, shown in the case details. |
| **Packet capture** | The SLS "Packet" column: a packet captured with the threat, decoded by the tool and downloadable as `.pcap`. |
