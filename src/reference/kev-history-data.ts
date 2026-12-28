/**
 * @fileoverview Bundled CISA KEV revision and removal log generated from
 * `cisagov/kev-data` (branch `develop`, `known_exploited_vulnerabilities.json`,
 * CC0-1.0). Regenerate with `bun run kev-history:generate`.
 * @module reference/kev-history-data
 */

import type { BundledKevHistoryData } from '@/services/kev-catalog/types.js';

/** Bundled KEV revision and removal history starting at 2025-01-27. */
export const BUNDLED_KEV_HISTORY: BundledKevHistoryData = {
  start: '2025-01-27',
  through: '2026-12-23',
  baselineSha: '2907ab2297f5f3350e92cc0e1359bcc703371a57',
  baselineCommitDate: '2026-12-23T19:50:11Z',
  lastCommitSha: '2907ab2297f5f3350e92cc0e1359bcc703371a57',
  lastCommitDate: '2026-12-23T19:50:11Z',
  removed: [
    {
      cveId: 'CVE-2025-4664',
      removedOn: '2025-06-09',
      lastDueDate: '2025-06-05',
    },
    {
      cveId: 'CVE-2025-6264',
      removedOn: '2025-10-22',
      lastDueDate: '2025-11-04',
    },
    {
      cveId: 'CVE-2026-69836',
      removedOn: '2026-08-21',
      lastDueDate: '2026-08-24',
    },
    {
      cveId: 'CVE-2026-80325',
      removedOn: '2026-12-18',
      lastDueDate: '2026-12-07',
    },
    {
      cveId: 'CVE-2026-80326',
      removedOn: '2026-12-18',
      lastDueDate: '2026-12-07',
    },
  ],
  revisions: {
    'CVE-2008-2992': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2012-0158': [
      {
        catalogVersion: '2026.08.21',
        changedOn: '2026-08-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2012-1710': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2012-4681': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2013-0422': [
      {
        catalogVersion: '2026.05.21',
        changedOn: '2026-05-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2014-1812': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2015-2291': [
      {
        catalogVersion: '2025.04.29',
        changedOn: '2025-04-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2015-7645': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2016-0189': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2016-4117': [
      {
        catalogVersion: '2026.09.04',
        changedOn: '2026-09-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2016-7255': [
      {
        catalogVersion: '2026.09.09',
        changedOn: '2026-09-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2017-6884': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2018-0802': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2018-8639': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-0708': [
      {
        catalogVersion: '2025.07.18',
        changedOn: '2025-07-18',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-0803': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-0859': [
      {
        catalogVersion: '2026.09.09',
        changedOn: '2026-09-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-11510': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2019-11580': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-15107': [
      {
        catalogVersion: '2026.05.22',
        changedOn: '2026-05-22',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-5591': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2019-6693': [
      {
        catalogVersion: '2025.07.14',
        changedOn: '2025-07-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2020-0601': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2020-01-29',
        to: '2022-05-03',
      },
    ],
    'CVE-2020-0618': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2020-0968': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2020-1350': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2020-07-24',
        to: '2022-05-03',
      },
    ],
    'CVE-2020-1472': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2020-09-21',
        to: '2022-05-03',
      },
    ],
    'CVE-2020-29574': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2020-5135': [
      {
        catalogVersion: '2026.08.21',
        changedOn: '2026-08-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2020-8243': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2020-8260': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-22205': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2021-22893': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-22894': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-22899': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-22900': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-23',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-26855': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-16',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-26857': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-16',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-26858': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-16',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-27065': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-04-16',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-34527': [
      {
        catalogVersion: '2025.12.17',
        changedOn: '2025-12-17',
        field: 'dueDate',
        from: '2021-07-20',
        to: '2022-05-03',
      },
    ],
    'CVE-2021-4034': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2021-40438': [
      {
        catalogVersion: '2026.07.23',
        changedOn: '2026-07-23',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2021-43226': [
      {
        catalogVersion: '2026.08.21',
        changedOn: '2026-08-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2021-43890': [
      {
        catalogVersion: '2025.05.13',
        changedOn: '2025-05-13',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2021-44529': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-0995': [
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'dueDate',
        from: '2026-09-09',
        to: '2026-08-29',
      },
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'forensicTriage',
        from: 'No',
        to: 'Yes',
      },
    ],
    'CVE-2022-21882': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-21999': [
      {
        catalogVersion: '2025.05.13',
        changedOn: '2025-05-13',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-2294': [
      {
        catalogVersion: '2025.05.13',
        changedOn: '2025-05-13',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-27924': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-27925': [
      {
        catalogVersion: '2025.04.04',
        changedOn: '2025-04-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-30190': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-30333': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-37042': [
      {
        catalogVersion: '2025.04.04',
        changedOn: '2025-04-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-37969': [
      {
        catalogVersion: '2026.09.04',
        changedOn: '2026-09-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-41091': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-41352': [
      {
        catalogVersion: '2026.09.09',
        changedOn: '2026-09-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2022-42475': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-20867': [
      {
        catalogVersion: '2026.12.15',
        changedOn: '2026-12-16',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-21529': [
      {
        catalogVersion: '2026.04.21',
        changedOn: '2026-04-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-22894': [
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'forensicTriage',
        from: 'No',
        to: 'Yes',
      },
    ],
    'CVE-2023-23376': [
      {
        catalogVersion: '2025.03.18',
        changedOn: '2025-03-18',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-27351': [
      {
        catalogVersion: '2026.04.21',
        changedOn: '2026-04-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-43208': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-44487': [
      {
        catalogVersion: '2025.04.16',
        changedOn: '2025-04-16',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.',
        to: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
      },
    ],
    'CVE-2023-46805': [
      {
        catalogVersion: '2025.10.08',
        changedOn: '2025-10-08',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2023-48365': [
      {
        catalogVersion: '2025.03.18',
        changedOn: '2025-03-18',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-0012': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-10441': [
      {
        catalogVersion: '2026.11.23',
        changedOn: '2026-11-23',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-1086': [
      {
        catalogVersion: '2025.10.30',
        changedOn: '2025-10-30',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-1708': [
      {
        catalogVersion: '2026.05.14',
        changedOn: '2026-05-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-21412': [
      {
        catalogVersion: '2025.10.08',
        changedOn: '2025-10-08',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-21762': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-21887': [
      {
        catalogVersion: '2025.10.08',
        changedOn: '2025-10-08',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-21893': [
      {
        catalogVersion: '2025.10.08',
        changedOn: '2025-10-08',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-23692': [
      {
        catalogVersion: '2026.08.06',
        changedOn: '2026-08-06',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-24919': [
      {
        catalogVersion: '2025.02.25',
        changedOn: '2025-02-25',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-27199': [
      {
        catalogVersion: '2026.04.21',
        changedOn: '2026-04-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-30051': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-30088': [
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-3400': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-38094': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-41713': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-49039': [
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-51567': [
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-53704': [
      {
        catalogVersion: '2025.12.19',
        changedOn: '2025-12-19',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-55550': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-55591': [
      {
        catalogVersion: '2025.03.18',
        changedOn: '2025-03-18',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-57726': [
      {
        catalogVersion: '2026.05.14',
        changedOn: '2026-05-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-57727': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-57728': [
      {
        catalogVersion: '2026.05.14',
        changedOn: '2026-05-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-9474': [
      {
        catalogVersion: '2025.10.29',
        changedOn: '2025-10-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2024-9680': [
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-0108': [
      {
        catalogVersion: '2025.02.18',
        changedOn: '2025-02-18',
        field: 'dueDate',
        from: '2025-04-08',
        to: '2025-03-11',
      },
    ],
    'CVE-2025-0282': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-10035': [
      {
        catalogVersion: '2025.10.06',
        changedOn: '2025-10-06',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-14733': [
      {
        catalogVersion: '2026.09.08',
        changedOn: '2026-09-08',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-22225': [
      {
        catalogVersion: '2026.02.04',
        changedOn: '2026-02-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-22457': [
      {
        catalogVersion: '2025.04.07',
        changedOn: '2025-04-07',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
        to: 'Apply mitigations as set forth in the CISA instructions linked below.',
      },
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-23006': [
      {
        catalogVersion: '2025.05.12',
        changedOn: '2025-05-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-26399': [
      {
        catalogVersion: '2026.08.04',
        changedOn: '2026-08-04',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-26633': [
      {
        catalogVersion: '2025.03.31',
        changedOn: '2025-03-31',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-29824': [
      {
        catalogVersion: '2025.04.09',
        changedOn: '2025-04-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-29927': [
      {
        catalogVersion: '2026.12.22',
        changedOn: '2026-12-22',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
        to: "Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines.",
      },
    ],
    'CVE-2025-30066': [
      {
        catalogVersion: '2025.03.31',
        changedOn: '2025-03-31',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
        to: 'Apply mitigations as set forth in the CISA instructions linked below. Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
      },
    ],
    'CVE-2025-30154': [
      {
        catalogVersion: '2025.03.31',
        changedOn: '2025-03-31',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
        to: 'Apply mitigations as set forth in the CISA instructions linked below. Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
      },
    ],
    'CVE-2025-31161': [
      {
        catalogVersion: '2025.04.09',
        changedOn: '2025-04-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-31324': [
      {
        catalogVersion: '2025.05.15',
        changedOn: '2025-05-15',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-3248': [
      {
        catalogVersion: '2026.07.07',
        changedOn: '2026-07-07',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-3928': [
      {
        catalogVersion: '2025.04.29',
        changedOn: '2025-04-29',
        field: 'dueDate',
        from: '2025-05-17',
        to: '2025-05-19',
      },
    ],
    'CVE-2025-42999': [
      {
        catalogVersion: '2026.08.06',
        changedOn: '2026-08-06',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-4664': [
      {
        catalogVersion: '2025.06.09',
        changedOn: '2025-06-09',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    ],
    'CVE-2025-49704': [
      {
        catalogVersion: '2025.07.24',
        changedOn: '2025-07-25',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
      {
        catalogVersion: '2025.08.05',
        changedOn: '2025-08-05',
        field: 'requiredAction',
        from: 'CISA recommends disconnecting public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS). For example, SharePoint Server 2013 and earlier versions are end-of-life and should be discontinued if still in use. For supported versions, please follow the mitigations according to CISA and vendor instructions. Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
        to: 'Disconnect public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS) to include SharePoint Server 2013 and earlier versions. For supported versions, please follow the mitigations according to CISA (URL listed below in Notes) and vendor instructions (URL listed below in Notes). Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
      },
    ],
    'CVE-2025-49706': [
      {
        catalogVersion: '2025.07.24',
        changedOn: '2025-07-25',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
      {
        catalogVersion: '2025.08.05',
        changedOn: '2025-08-05',
        field: 'requiredAction',
        from: 'CISA recommends disconnecting public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS). For example, SharePoint Server 2013 and earlier versions are end-of-life and should be discontinued if still in use. For supported versions, please follow the mitigations according to CISA and vendor instructions. Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
        to: 'Disconnect public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS) to include SharePoint Server 2013 and earlier versions. For supported versions, please follow the mitigations according to CISA (URL listed below in Notes) and vendor instructions (URL listed below in Notes). Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
      },
    ],
    'CVE-2025-52691': [
      {
        catalogVersion: '2026.04.21',
        changedOn: '2026-04-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-53770': [
      {
        catalogVersion: '2025.08.05',
        changedOn: '2025-08-05',
        field: 'requiredAction',
        from: 'CISA recommends configuring AMSI integration in SharePoint and deploying Defender AV on all SharePoint servers. If AMSI cannot be enabled, CISA recommends disconnecting affected products that are public-facing on the internet from service until official mitigations are available. Once mitigations are provided, apply them according to CISA and vendor instructions. Follow the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
        to: 'Disconnect public-facing versions of SharePoint Server that have reached their end-of-life (EOL) or end-of-service (EOS) to include SharePoint Server 2013 and earlier versions. For supported versions, please follow the mitigations according to CISA (URL listed below in Notes) and vendor instructions (URL listed below in Notes). Adhere to the applicable BOD 22-01 guidance for cloud services or discontinue use of the product if mitigations are not available.',
      },
      {
        catalogVersion: '2025.08.05',
        changedOn: '2025-08-05',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-54253': [
      {
        catalogVersion: '2025.10.15',
        changedOn: '2025-10-15',
        field: 'dueDate',
        from: '2025-11-06',
        to: '2025-11-05',
      },
    ],
    'CVE-2025-54309': [
      {
        catalogVersion: '2026.12.15',
        changedOn: '2026-12-16',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-55182': [
      {
        catalogVersion: '2025.12.09',
        changedOn: '2025-12-09',
        field: 'dueDate',
        from: '2025-12-26',
        to: '2025-12-12',
      },
      {
        catalogVersion: '2025.12.12',
        changedOn: '2025-12-12',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-5777': [
      {
        catalogVersion: '2025.08.18',
        changedOn: '2025-08-18',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-60710': [
      {
        catalogVersion: '2026.08.14',
        changedOn: '2026-08-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-61882': [
      {
        catalogVersion: '2025.10.06',
        changedOn: '2025-10-06',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
      {
        catalogVersion: '2025.10.06',
        changedOn: '2025-10-06',
        field: 'dueDate',
        from: '2025-10-28',
        to: '2025-10-27',
      },
    ],
    'CVE-2025-61884': [
      {
        catalogVersion: '2025.10.21',
        changedOn: '2025-10-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2025-62593': [
      {
        catalogVersion: '2026.08.17',
        changedOn: '2026-08-17',
        field: 'dueDate',
        from: '2026-08-21',
        to: '2026-08-20',
      },
    ],
    'CVE-2025-6264': [
      {
        catalogVersion: '2025.10.14',
        changedOn: '2025-10-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
      {
        catalogVersion: '2025.10.22',
        changedOn: '2025-10-22',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    ],
    'CVE-2025-8088': [
      {
        catalogVersion: '2026.08.06',
        changedOn: '2026-08-06',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-0257': [
      {
        catalogVersion: '2026.07.21',
        changedOn: '2026-07-21',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-0300': [
      {
        catalogVersion: '2026.05.13',
        changedOn: '2026-05-13',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.    Until the vendor releases an official fix, the following workaround should be implemented:  - Restrict User-ID Authentication Portal access to only trusted zones.  - Disable User-ID Authentication Portal if not required.',
        to: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable. Until the vendor releases an official fix, the following workaround should be implemented:  - Restrict User-ID Authentication Portal access to only trusted zones.  - Disable User-ID Authentication Portal if not required. 5/13/2026: Palo Alto has released a variety of patches. If these are relevant to your environment, please apply the designated patch.',
      },
    ],
    'CVE-2026-12569': [
      {
        catalogVersion: '2026.07.24',
        changedOn: '2026-07-24',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
      {
        catalogVersion: '2026.10.13',
        changedOn: '2026-10-13',
        field: 'forensicTriage',
        from: 'No',
        to: 'Yes',
      },
    ],
    'CVE-2026-1281': [
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
      {
        catalogVersion: '2026.01.29',
        changedOn: '2026-01-29',
        field: 'catalogMembership',
        from: 'removed',
        to: 'listed',
      },
    ],
    'CVE-2026-142748': [
      {
        catalogVersion: '2026.12.10',
        changedOn: '2026-12-10',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-15409': [
      {
        catalogVersion: '2026.08.03',
        changedOn: '2026-08-03',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-15410': [
      {
        catalogVersion: '2026.08.03',
        changedOn: '2026-08-03',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-1731': [
      {
        catalogVersion: '2026.02.19',
        changedOn: '2026-02-19',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-20316': [
      {
        catalogVersion: '2026.09.10',
        changedOn: '2026-09-10',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-21962': [
      {
        catalogVersion: '2026.08.26',
        changedOn: '2026-08-26',
        field: 'requiredAction',
        from: 'Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.',
        to: "Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines.",
      },
    ],
    'CVE-2026-23760': [
      {
        catalogVersion: '2026.02.26',
        changedOn: '2026-02-26',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-24423': [
      {
        catalogVersion: '2026.02.05',
        changedOn: '2026-02-05',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-33825': [
      {
        catalogVersion: '2026.06.29',
        changedOn: '2026-06-29',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-41940': [
      {
        catalogVersion: '2026.05.05',
        changedOn: '2026-05-05',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-45321': [
      {
        catalogVersion: '2026.05.28',
        changedOn: '2026-05-28',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-45659': [
      {
        catalogVersion: '2026.08.10',
        changedOn: '2026-08-10',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-48027': [
      {
        catalogVersion: '2026.05.28',
        changedOn: '2026-05-28',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-50751': [
      {
        catalogVersion: '2026.06.09',
        changedOn: '2026-06-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-59310': [
      {
        catalogVersion: '2026.09.11',
        changedOn: '2026-09-11',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-63077': [
      {
        catalogVersion: '2026.09.23',
        changedOn: '2026-09-23',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-69836': [
      {
        catalogVersion: '2026.08.21',
        changedOn: '2026-08-21',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    ],
    'CVE-2026-72898': [
      {
        catalogVersion: '2026.12.08',
        changedOn: '2026-12-09',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      },
    ],
    'CVE-2026-80325': [
      {
        catalogVersion: '2026.12.18',
        changedOn: '2026-12-18',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    ],
    'CVE-2026-80326': [
      {
        catalogVersion: '2026.12.18',
        changedOn: '2026-12-18',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    ],
    'CVE-2026-86950': [
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'dueDate',
        from: '2026-10-02',
        to: '2026-10-13',
      },
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'forensicTriage',
        from: 'Yes',
        to: 'No',
      },
    ],
    'CVE-2026-88779': [
      {
        catalogVersion: '2026.10.08',
        changedOn: '2026-10-08',
        field: 'forensicTriage',
        from: 'Yes',
        to: 'No',
      },
    ],
  },
};
