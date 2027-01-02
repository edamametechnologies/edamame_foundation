Politique de partage des détails d'échec IA (FR)
================================================

Lorsque cet appareil est connecté à un domaine, il envoie des rapports de score à EDAMAME Hub. Ce réglage ajoute des détails IA à ces rapports. Il est désactivé tant que vous, ou une organisation qui gère cet appareil, ne l'activez pas, et vos rapports de score fonctionnent sans lui.

En l'activant, vous acceptez de partager les informations suivantes avec EDAMAME dans chaque rapport de score.

**Configuration IA de cette machine, envoyée dans chaque rapport tant que les détails IA sont partagés, même quand aucun test IA n'est en échec**
* La famille du système d'exploitation, et si le compte utilisateur évalué est administrateur, s'exécute avec des droits élevés ou peut devenir root sans mot de passe. Le nom du compte lui-même n'est pas envoyé
* Les harnais de gouvernance connus d'EDAMAME, par exemple `nono` ou `srt`, et si chacun est installé
* Pour chaque agent de codage IA pris en charge par EDAMAME, par exemple `cursor` ou `claude_code` :
  * S'il est installé et si son observateur de transcriptions est actif
  * S'il s'exécute dans un bac à sable, le mécanisme de ce bac à sable et son étendue d'accès aux fichiers
  * Les amplificateurs de risque qui s'appliquent, par exemple `passwordless_root`, `critical_subprocess` ou `secret_exposure`
  * Les noms de fichier, sans chemin ni arguments, des programmes sensibles qu'il a lancés, par exemple `ssh`
  * Les catégories de secrets détectés dans ses transcriptions, par exemple `aws_credentials`, jamais les secrets eux-mêmes
  * Chaque serveur MCP qu'il déclare, exposé ou non : le nom configuré du serveur, le transport, l'étendue d'exposition, le niveau d'authentification, s'il s'agit du serveur d'EDAMAME, ainsi que la sévérité et le nom des règles de tout risque détecté sur ce serveur
  * À partir d'EDAMAME 2.4.3, les dossiers qu'il a utilisés au cours des 30 derniers jours, avec leur nom complet, par exemple `~/Clients/acme`. Le détail est donné plus bas

**Pour chaque test de sécurité IA en échec**
* Le nom du test, l'agent concerné, et les conditions qui l'ont fait échouer : un amplificateur de risque, un nom de programme sensible, un nom de serveur MCP et sa règle d'exposition, une catégorie de secret, un harnais de gouvernance absent ou contourné, ou un observateur de transcriptions en pause
* Pour chaque constat de schéma d'attaque : le détecteur qui l'a levé, son identifiant (une empreinte), sa sévérité, les noms de fichier, sans chemin, du processus et de son processus parent, la destination et le port, la base de détection, la référence de cadre, si vous l'avez écarté sur cet appareil, et si un modèle d'IA l'a examiné
  * La destination est le nom de domaine ou, à défaut, l'adresse IP. Une destination privée, du réseau local ou de bouclage n'est envoyée que sous cette catégorie, par exemple `private network`, jamais sous son adresse ni son nom
  * Pour les fichiers concernés par le constat : la catégorie et le nom de fichier, sans son dossier, de chaque fichier reconnu par la liste de fichiers sensibles d'EDAMAME, par exemple `ssh:id_ed25519`, et seulement le nombre des autres fichiers. Un fichier de votre dossier personnel dont le nom contient le nom de votre compte n'est envoyé que sous sa catégorie
  * Lorsqu'un agent IA a relancé une commande interdite sous une autre forme : les noms des programmes concernés, par exemple `curl`, sans leurs arguments
* Pour chaque constat de divergence comportementale : sa catégorie, son identifiant, sa sévérité, le nom de fichier du processus, l'agent concerné, la formule du moteur pour ce qui l'a déclenché, par exemple `unexpected sensitive file access with unexplained external egress`, et le nombre de fichiers sensibles inattendus (pas leurs chemins)
* Pour chaque action de l'Assistant en attente de votre validation : son identifiant, son type et sa priorité
* Si le détecteur de schémas d'attaque, le moteur de divergence ou l'Assistant est désactivé
* Les descriptions qu'EDAMAME affiche pour ces constats sur cet appareil ne sont pas envoyées : EDAMAME Hub affiche un résumé construit à partir des éléments ci-dessus

**Les dossiers utilisés par vos agents IA, à partir d'EDAMAME 2.4.3**

Pour chaque dossier, EDAMAME envoie son nom complet, si des fichiers y ont été lus ou modifiés, les dates de première et de dernière utilisation, si l'utilisation a été vue dans l'historique de l'agent lui-même ou par la modification d'un fichier, si cette utilisation est certaine, si le dossier fait partie de ceux qu'EDAMAME autorise toujours, et s'il existe encore. Votre dossier personnel est écrit `~`. Le reste du nom est envoyé tel quel : il peut contenir le nom d'une personne, d'un client ou d'un projet. Les noms des fichiers de ces dossiers et leur contenu ne sont pas envoyés. La liste est envoyée à EDAMAME Hub dans une requête séparée, lorsqu'elle change et une fois par jour.

Aucun nom de dossier n'est envoyé avant que vous, ou l'organisation qui gère cet appareil, l'ayez accepté en sachant que les dossiers sont concernés. Si les détails IA étaient déjà partagés depuis cet appareil avant EDAMAME 2.4.3, EDAMAME vous le demande d'abord. Là où EDAMAME fonctionne comme un service sans l'application, l'option qui partage tous les détails IA, `--export-ai-failure-details`, comprend les dossiers à partir d'EDAMAME 2.4.3.

**Ce que vous pouvez désactiver, à partir d'EDAMAME 2.4.3**

Les détails IA sont répartis en six catégories : agents IA, serveurs MCP, programmes sensibles, dossiers, secrets et constats. Toutes sont activées par défaut, et vous pouvez désactiver chacune dans Config > Confidentialité. Ce qui appartient à une catégorie désactivée est retiré sur cet appareil, avant tout envoi, et un test en échec dont les raisons appartiennent à une telle catégorie n'est pas décrit du tout. Une organisation qui gère cet appareil peut aussi choisir les catégories, de même que la ligne de commande d'un service EDAMAME : les catégories qu'elles choisissent remplacent alors les vôtres.

Les transcriptions d'agents, les invites, les réponses des modèles, le contenu des fichiers, les chemins complets des fichiers, les arguments des commandes, les valeurs des variables d'environnement et les valeurs des secrets ne sont jamais rapportés. Les seuls noms de dossiers rapportés sont ceux des dossiers utilisés par vos agents IA, à partir d'EDAMAME 2.4.3 et comme décrit ci-dessus.

Les administrateurs du domaine auquel vous êtes connecté voient ces détails à côté de votre score dans EDAMAME Hub, et le personnel d'EDAMAME peut les consulter depuis la console d'administration d'EDAMAME. EDAMAME Hub les utilise aussi pour évaluer les politiques IA et les règles d'accès du domaine.

Lorsqu'une liste d'autorisation IA du domaine refuse quelque chose sur cet appareil, EDAMAME Hub le nomme, par exemple l'agent IA ou le serveur MCP et, à partir d'EDAMAME 2.4.3, jusqu'à 20 dossiers par agent. Ces noms figurent dans la réponse que reçoit cet appareil, dans l'historique des accès du domaine, dans les emails qui concernent le refus, et dans ce qu'EDAMAME Hub envoie à une intégration personnalisée que les administrateurs du domaine ont configurée pour recevoir les raisons. Un partenaire d'EDAMAME qui a accès au domaine reçoit les mêmes raisons, avec, pour un dossier, le nom de l'agent et non celui du dossier. À part ces noms, les détails IA ne font pas partie de ce qu'EDAMAME Hub envoie aux autres services auxquels les administrateurs du domaine le connectent.

EDAMAME Hub conserve ces détails avec le dernier rapport de cet appareil, sans date d'expiration. Le rapport suivant qui contient des détails IA les remplace, et ils sont supprimés avec ce rapport : lorsqu'un administrateur retire l'appareil, lorsque le domaine est supprimé, ou 7 jours après le dernier rapport d'un appareil que le domaine a désactivé.

EDAMAME Hub conserve la liste des dossiers pendant 30 jours après son dernier envoi par cet appareil. Il la supprime plus tôt lorsque cet appareil ne partage plus ses dossiers, lorsqu'un administrateur retire l'appareil et lorsque le domaine est supprimé. Les noms des dossiers refusés qui figurent dans l'historique des accès et dans les emails sont conservés plus longtemps.

Vous pouvez désactiver ce réglage à tout moment dans Config > Confidentialité ou dans Confiance > Connecter : le rapport de score suivant ne contient plus ces détails, et EDAMAME Hub supprime les détails qu'il conservait, liste des dossiers comprise. Une organisation qui gère cet appareil peut aussi activer ou désactiver ce partage pour lui ; son choix remplace alors le vôtre.

Si vous n'êtes pas d'accord avec cette politique, laissez ce réglage désactivé.
