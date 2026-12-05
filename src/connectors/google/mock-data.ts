import type { DraftEvent } from './event.js';
import { GOOGLE_SOURCES, type GoogleSourceId } from './sources.js';

/**
 * Fictional company used for the demo: Helios Robotics (≈150 people).
 * Every name, address and number below is invented. The items seed the demo scenarios:
 * budget contradiction, payment-module bus factor, GDPR incident, duplicated tasks, treasury drift.
 */
const domain = 'helios-robotics.example';
const people = {
  camille: { name: 'Camille Martin', email: `camille.martin@${domain}` },   // DG
  thomas: { name: 'Thomas Petit', email: `thomas.petit@${domain}` },       // Finance
  hugo: { name: 'Hugo Bernard', email: `hugo.bernard@${domain}` },         // Lead dev paiement
  lea: { name: 'Léa Dubois', email: `lea.dubois@${domain}` },              // DPO
  sarah: { name: 'Sarah Moreau', email: `sarah.moreau@${domain}` },        // Produit
  julien: { name: 'Julien Roux', email: `julien.roux@${domain}` },         // Support
  ines: { name: 'Inès Garcia', email: `ines.garcia@${domain}` },           // Marketing
};

const ago = (now: Date, days: number, hour = 10) => {
  const d = new Date(now.getTime() - days * 86_400_000);
  d.setUTCHours(hour, 0, 0, 0);
  return d.toISOString();
};

function gmail(now: Date): DraftEvent[] {
  const mail = (id: string, days: number, from: typeof people.camille, to: string[], subject: string, content: string): DraftEvent => ({
    sourceTool: GOOGLE_SOURCES.gmail.sourceTool,
    sourceId: `mock-gmail-${id}`,
    sourceUrl: `https://mail.google.com/mail/u/0/#all/mock-${id}`,
    timestamp: ago(now, days),
    author: { name: from.name, email: from.email },
    title: subject,
    content,
    contentType: 'message',
    visibility: 'private',
    readEmails: [from.email, ...to],
    metadata: { thread_id: `mock-${id}`, labels: ['INBOX'], to, cc: [], attachments: [], mock: true },
  });
  return [
    mail('budget-cloud', 3, people.thomas, [people.camille.email],
      'Dépassement budget cloud — novembre',
      "Camille,\n\nLa facture cloud de novembre est à 42 300 €, pour 30 000 € prévus (+41 %). La hausse vient des environnements de test du module paiement qui ne sont jamais éteints.\nÀ ce rythme, la prévision de trésorerie T1 2027 est décalée de 37 000 €.\n\nThomas"),
    mail('bug-3ds', 2, people.julien, [people.hugo.email],
      'Bug récurrent : échec des paiements 3DS (3e fois ce mois)',
      "Hugo,\n\nTroisième vague de tickets aujourd'hui : les paiements par carte avec 3D Secure échouent pour les clients belges. Même symptôme que les 4 et 18 novembre.\nTu es le seul à connaître le module paiement, peux-tu documenter le correctif cette fois ?\n\nJulien (Support)"),
    mail('client-rgpd', 1, people.julien, [`support@${domain}`],
      'TR: Problème de remboursement — client Durand',
      "Transféré depuis le formulaire client.\nNom : Paul Durand — Téléphone : 06 00 00 00 00 — IBAN : FR76 0000 0000 0000 0000 0000 000\nLe client demande le remboursement de sa commande #48213.\n(Ces données ont été copiées dans le ticket public SUP-1192.)"),
    mail('landing-mkt', 5, people.ines, [`marketing@${domain}`],
      'Kick-off refonte de la landing page',
      "Bonjour l'équipe,\n\nOn lance la refonte de la landing page produit la semaine prochaine (maquettes + textes). Objectif : livraison mi-janvier.\n\nInès"),
  ];
}

function drive(now: Date): DraftEvent[] {
  const doc = (id: string, days: number, owner: typeof people.camille, title: string, content: string,
    visibility: DraftEvent['visibility'], readEmails: string[]): DraftEvent => ({
    sourceTool: GOOGLE_SOURCES.drive.sourceTool,
    sourceId: `mock-drive-${id}`,
    sourceUrl: `https://docs.google.com/document/d/mock-${id}/edit`,
    timestamp: ago(now, days, 14),
    author: { name: owner.name, email: owner.email },
    title,
    content,
    contentType: 'doc',
    visibility,
    readEmails: [owner.email, ...readEmails],
    metadata: { mime_type: 'application/vnd.google-apps.document', content_extracted: true, owners: [owner.email], mock: true },
  });
  return [
    doc('roadmap', 10, people.sarah, 'Roadmap produit 2027',
      "Roadmap produit 2027\n\nT1 : stabilisation du module paiement, refonte de la landing page.\nT2 : application mobile.\n\nDécision du comité de direction du 18/11 : le budget de l'application mobile (180 k€) n'est PAS validé. Il est en attente d'arbitrage de la DG après la clôture de la prévision de trésorerie T1.",
      'domain', []),
    doc('paiement', 40, people.hugo, 'Module paiement — notes techniques',
      "Notes personnelles sur le module paiement (PSP, 3DS, webhooks de remboursement).\nProcédure de reprise après incident 3DS : relancer le worker `psp-sync`, puis vider la file `refund-retry`.\nNon partagé : à documenter dans le wiki.",
      'restricted', []),
    doc('tresorerie', 4, people.thomas, 'Prévision de trésorerie 2027',
      'mois,encaissements_k€,décaissements_k€,solde_fin_k€\n2027-01,410,455,1220\n2027-02,420,470,1170\n2027-03,430,500,1100\nHypothèse cloud : 30 k€/mois (réel novembre : 42,3 k€)',
      'restricted', [people.camille.email]),
    doc('onboarding', 25, people.julien, 'Guide du nouvel arrivant',
      "Bienvenue chez Helios Robotics !\n\n1. Comptes : Google Workspace, Slack, Jira.\n2. Support : les incidents paiement se remontent dans #support-paiement.\n3. Contact RGPD : Léa Dubois (DPO).",
      'domain', []),
    doc('landing-produit', 6, people.sarah, 'Spécifications — nouvelle landing page',
      "Spécifications de la nouvelle landing page produit : nouveau hero, comparatif, témoignages clients. Responsable : équipe Produit. Démarrage prévu la semaine prochaine.",
      'domain', []),
  ];
}

function calendar(now: Date): DraftEvent[] {
  const meeting = (id: string, days: number, organizer: typeof people.camille, title: string,
    attendees: (typeof people.camille)[], description: string): DraftEvent => {
    const start = ago(now, days, 9);
    const end = new Date(new Date(start).getTime() + 3_600_000).toISOString();
    return {
      sourceTool: GOOGLE_SOURCES.calendar.sourceTool,
      sourceId: `mock-calendar-${id}`,
      sourceUrl: `https://calendar.google.com/calendar/event?eid=mock-${id}`,
      timestamp: start,
      author: { name: organizer.name, email: organizer.email },
      title,
      content: `${title}\nDébut : ${start} — Fin : ${end}\nParticipants : ${attendees.map((a) => a.name).join(', ')}\n\n${description}`,
      contentType: 'event',
      visibility: 'restricted',
      readEmails: [organizer.email, ...attendees.map((a) => a.email)],
      metadata: { start, end, all_day: false, attendees: attendees.map((a) => ({ email: a.email, response: 'accepted', organizer: false })), mock: true },
    };
  };
  return [
    meeting('codir', 1, people.camille, 'Comité de direction hebdomadaire', [people.thomas, people.sarah, people.lea],
      'Ordre du jour : dérive du budget cloud, arbitrage application mobile, incident RGPD SUP-1192.'),
    meeting('3ds', -1, people.hugo, 'Point incident paiement 3DS', [people.julien],
      'Analyse des échecs 3DS récurrents et rédaction de la procédure de reprise.'),
    meeting('landing', -2, people.ines, 'Atelier refonte landing page', [people.sarah],
      'Atelier maquettes de la nouvelle landing page (équipe Marketing).'),
  ];
}

const generators: Record<GoogleSourceId, (now: Date) => DraftEvent[]> = { gmail, drive, calendar };

export const mockDrafts = (source: GoogleSourceId, now: Date) => generators[source](now);
