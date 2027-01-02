AI Failure Details Sharing Policy (EN)
======================================

When this device is connected to a domain, it sends score reports to EDAMAME Hub. This setting adds AI details to those reports. It is off unless you, or an organization that manages this device, turn it on, and your score reports work without it.

By turning it on, you agree to share the following information with EDAMAME in each score report.

**AI setup of this machine, sent in every report while AI details are shared, even when no AI check is failing**
* The operating system family, and whether the assessed user account is an administrator, runs elevated or can become root without a password. The account name itself is not sent
* The governance harnesses EDAMAME knows, for example `nono` or `srt`, and whether each one is installed
* For every AI coding agent EDAMAME supports, for example `cursor` or `claude_code`:
  * Whether it is installed and whether its transcript observer is running
  * Whether it runs in a sandbox, the sandbox mechanism and its file access scope
  * Which risk amplifiers apply, for example `passwordless_root`, `critical_subprocess` or `secret_exposure`
  * The file names, without paths or arguments, of the sensitive programs it launched, for example `ssh`
  * The categories of secrets found in its transcripts, for example `aws_credentials`, never the secrets themselves
  * Every MCP server it declares, whether exposed or not: the configured server name, the transport, the exposure scope, the authentication strength, whether it is EDAMAME's own server, and the severity and rule names of any risk found on it
  * From EDAMAME 2.4.3, the folders it used in the last 30 days, with their full names, for example `~/Clients/acme`. The details are below

**For each failing AI agent security check**
* The name of the check, the agent it concerns, and the conditions that made it fail: a risk amplifier, a sensitive program name, an MCP server name and exposure rule, a secret category, a missing or bypassed governance harness, or a paused transcript observer
* For each attack pattern finding: the detector that raised it, its identifier (a hash), its severity, the file names, without paths, of the process and of its parent process, the destination and port, the detection basis, the framework reference, whether you dismissed it on this device, and whether an AI model reviewed it
  * The destination is the domain name or, when there is none, the IP address. A private, local-network or loopback destination is sent only as that category, for example `private network`, never as its address or name
  * For the files the finding touched: the category and the file name, without its folder, of each file EDAMAME's sensitive-file list recognizes, for example `ssh:id_ed25519`, and only the number of other files. A file in your home folder whose name contains your account name is sent as its category alone
  * When an AI agent re-ran a denied command under another spelling: the names of the programs involved, for example `curl`, without their arguments
* For each behavioral divergence finding: its category, identifier, severity, the file name of the process, the agent concerned, the phrase the engine uses for what triggered it, for example `unexpected sensitive file access with unexplained external egress`, and the number of unexpected sensitive files (not their paths)
* For each Assistant action waiting for your review: its identifier, its type and its priority
* Whether the attack pattern detector, the divergence engine or the Assistant is switched off
* The descriptions EDAMAME shows for these findings on this device are not sent: EDAMAME Hub shows a summary built from the items above

**The folders your AI agents used, from EDAMAME 2.4.3**

For each folder, EDAMAME sends its full name, whether files in it were read or changed, when it was first and last used, whether the use was seen in the agent's own record or as a change of a file, whether that use is certain, whether the folder is one EDAMAME always allows, and whether it still exists. Your home folder is written `~`. The rest of the name is sent as it is: it can hold the name of a person, a customer or a project. The names of the files in these folders and their contents are not sent. The list goes to EDAMAME Hub in a request of its own, when it changes and once a day.

No folder name is sent before you, or the organization that manages this device, agreed to it knowing of the folders. If AI details were already shared from this device before EDAMAME 2.4.3, EDAMAME asks you first. Where EDAMAME runs as a service without the app, the option that shares all AI details, `--export-ai-failure-details`, includes the folders from EDAMAME 2.4.3.

**What you can turn off, from EDAMAME 2.4.3**

The AI details are in six categories: AI agents, MCP servers, sensitive programs, folders, secrets and findings. All are on by default, and you can turn each one off in Config > Privacy. What belongs to a category that is off is taken out on this device, before anything is sent, and a failing check whose reasons belong to such a category is not described at all. An organization that manages this device can choose the categories too, and so can the command line of an EDAMAME service: the categories they choose then replace yours.

Agent transcripts, prompts, model responses, file contents, full paths of files, command arguments, environment variable values and secret values are never reported. The only folder names reported are those of the folders your AI agents used, from EDAMAME 2.4.3 and as described above.

The administrators of the domain you are connected to see these details next to your score in EDAMAME Hub, and EDAMAME staff can view them through EDAMAME's administration console. EDAMAME Hub also uses them to evaluate the domain's AI policies and access rules.

When an AI allow list of the domain refuses something on this device, EDAMAME Hub names it, for example the AI agent or the MCP server and, from EDAMAME 2.4.3, up to 20 folders per agent. These names are in the answer this device receives, in the domain's access history, in the emails about the refusal, and in what EDAMAME Hub sends to a custom integration that the domain's administrators set up to receive the reasons. A partner of EDAMAME that has access to the domain receives the same reasons, for a folder with the name of the agent and not the name of the folder. Apart from these names, the AI details are not part of what EDAMAME Hub sends to other services the domain's administrators connect it to.

EDAMAME Hub keeps these details with the latest report of this device, with no expiry date. The next report that carries AI details replaces them, and they are deleted with that report: when an administrator removes the device, when the domain is deleted, or 7 days after the last report of a device the domain has disabled.

EDAMAME Hub keeps the list of folders for 30 days after this device last sent it. It deletes the list earlier when this device no longer shares its folders, when an administrator removes the device and when the domain is deleted. The names of refused folders in the access history and in the emails are kept longer than that.

You can turn this setting off at any time in Config > Privacy or in Trust > Connect: the next score report no longer carries these details, and EDAMAME Hub discards the details it kept, the list of folders included. An organization that manages this device can also turn this sharing on or off for it; its choice then replaces yours.

If you do not agree with this policy, leave this setting off.
