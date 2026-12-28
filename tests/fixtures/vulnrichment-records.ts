/**
 * @fileoverview CVE 5.x record fixtures for Vulnrichment tests — a record with
 * a full CISA-ADP SSVC block, one with CVSS/CWE but no SSVC metric, one with a
 * non-CISA ADP container only, and captured live REJECTED CVE records.
 * @module tests/fixtures/vulnrichment-records
 */

export function buildSsvcRecord(
  options: {
    automatable?: string;
    cveState?: string;
    exploitation?: string;
    ssvcTimestamp?: string;
    technicalImpact?: string;
  } = {},
): unknown {
  return {
    dataType: 'CVE_RECORD',
    dataVersion: '5.1',
    cveMetadata: {
      cveId: 'CVE-2026-12345',
      ...(options.cveState !== undefined ? { state: options.cveState } : {}),
    },
    containers: {
      adp: [
        {
          providerMetadata: { shortName: 'CISA-ADP' },
          metrics: [
            {
              other: {
                type: 'ssvc',
                content: {
                  version: '2.0.3',
                  timestamp: options.ssvcTimestamp ?? '2026-09-05T00:00:00Z',
                  role: 'CISA Coordinator',
                  options: [
                    { Exploitation: options.exploitation ?? 'active' },
                    { Automatable: options.automatable ?? 'yes' },
                    { 'Technical Impact': options.technicalImpact ?? 'total' },
                  ],
                },
              },
            },
            {
              cvssV3_1: {
                version: '3.1',
                baseScore: 9.8,
                baseSeverity: 'CRITICAL',
                vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
              },
            },
          ],
          problemTypes: [
            {
              descriptions: [{ cweId: 'CWE-20', description: 'CWE-20 Improper Input Validation' }],
            },
          ],
        },
      ],
    },
  };
}

/** Consumed CISA-ADP fields from cisagov/vulnrichment at 6fa0a3fe71639fbd086cf2575e83025b4ca17ad6. */
export const HISTORICAL_SSVC_RECORD = {
  cveMetadata: { cveId: 'CVE-2024-27834' },
  containers: {
    adp: [
      {
        providerMetadata: { shortName: 'CISA-ADP' },
        metrics: [
          {
            cvssV3_1: {
              version: '3.1',
              baseScore: 8.1,
              baseSeverity: 'HIGH',
              vectorString: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H',
            },
          },
          {
            other: {
              type: 'ssvc',
              content: {
                id: 'CVE-2024-27834',
                role: 'CISA Coordinator',
                options: [
                  { Exploitation: 'None' },
                  { Automatable: 'Yes' },
                  { 'Technical Impact': 'Total' },
                ],
                version: '2.0.3',
                timestamp: '2024-05-16T04:00:11.988391Z',
              },
            },
          },
        ],
        problemTypes: [
          {
            descriptions: [
              { cweId: 'CWE-277', description: 'CWE-277 Insecure Inherited Permissions' },
            ],
          },
        ],
      },
    ],
  },
};

/** A CISA-ADP container that carries CVSS/CWE but no SSVC metric. */
export const NO_SSVC_METRIC_RECORD = {
  dataType: 'CVE_RECORD',
  dataVersion: '5.1',
  cveMetadata: { cveId: 'CVE-2026-22222' },
  containers: {
    adp: [
      {
        providerMetadata: { shortName: 'CISA-ADP' },
        metrics: [
          {
            cvssV3_1: {
              version: '3.1',
              baseScore: 5.3,
              baseSeverity: 'MEDIUM',
              vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
            },
          },
        ],
        problemTypes: [],
      },
    ],
  },
};

/** A record whose adp[] holds a non-CISA provider only. */
export const NO_CISA_CONTAINER_RECORD = {
  dataType: 'CVE_RECORD',
  dataVersion: '5.1',
  cveMetadata: { cveId: 'CVE-2026-33333' },
  containers: {
    adp: [{ providerMetadata: { shortName: 'Vendor-SADP' }, metrics: [] }],
  },
};

/** Captured live REJECTED CVE record from cisagov/vulnrichment (CVE-2026-7891). */
export const REJECTED_CVE_2026_7891_RECORD = {
  dataType: 'CVE_RECORD',
  cveMetadata: {
    cveId: 'CVE-2026-7891',
    assignerOrgId: 'b87402ff-ae37-4194-9dae-31abdbd6f217',
    state: 'REJECTED',
    assignerShortName: 'DIVD',
    dateReserved: '2026-05-05T21:09:08.070Z',
    datePublished: '2026-05-07T21:07:22.206Z',
    dateUpdated: '2026-09-22T10:29:24.756Z',
    dateRejected: '2026-09-22T10:29:24.756Z',
  },
  containers: {
    cna: {
      rejectedReasons: [
        {
          lang: 'en',
          value:
            'This CVE has been retracted. Re-investigation confirmed the reported behavior is expected platform configuration and does not expose the protected attribute.',
        },
      ],
      providerMetadata: {
        orgId: 'cec7a2ec-15b4-4faf-bd53-b40f371f3a77',
        shortName: 'siemens',
        dateUpdated: '2026-09-22T10:29:24.756Z',
      },
    },
  },
  dataVersion: '5.2',
};

/** Captured live REJECTED duplicate CVE record with literal `**DUPLICATE**` (CVE-2024-3514). */
export const REJECTED_CVE_2024_3514_RECORD = {
  dataType: 'CVE_RECORD',
  dataVersion: '5.0',
  cveMetadata: {
    cveId: 'CVE-2024-3514',
    assignerOrgId: 'b15e7b5b-3da4-40ae-a43c-f7aa60e62599',
    state: 'REJECTED',
    assignerShortName: 'Wordfence',
    dateReserved: '2024-04-09T14:07:47.856Z',
    datePublished: '2024-04-09T18:58:35.883Z',
    dateUpdated: '2024-04-24T16:13:48.705Z',
    dateRejected: '2024-04-24T16:13:48.705Z',
  },
  containers: {
    cna: {
      rejectedReasons: [
        {
          lang: 'en',
          value: '**DUPLICATE** Please use CVE-2024-1846 instead.',
        },
      ],
      providerMetadata: {
        orgId: 'b15e7b5b-3da4-40ae-a43c-f7aa60e62599',
        shortName: 'Wordfence',
        dateUpdated: '2024-04-24T16:13:48.705Z',
      },
    },
  },
};

/** Captured live REJECTED CVE record carrying HTML supportingMedia alongside plain value (CVE-2024-7999). */
export const REJECTED_CVE_2024_7999_RECORD = {
  dataType: 'CVE_RECORD',
  dataVersion: '5.1',
  cveMetadata: {
    cveId: 'CVE-2024-7999',
    assignerOrgId: 'c09c270a-b464-47c1-9133-acb35b22c19a',
    state: 'REJECTED',
    assignerShortName: '@huntr_ai',
    dateReserved: '2024-08-19T23:11:36.038Z',
    datePublished: '2025-03-20T10:09:30.143Z',
    dateUpdated: '2025-04-15T15:50:22.034Z',
    dateRejected: '2025-04-15T15:50:22.034Z',
  },
  containers: {
    cna: {
      providerMetadata: {
        orgId: 'c09c270a-b464-47c1-9133-acb35b22c19a',
        shortName: '@huntr_ai',
        dateUpdated: '2025-04-15T15:50:22.034Z',
      },
      rejectedReasons: [
        {
          lang: 'en',
          supportingMedia: [
            {
              base64: false,
              type: 'text/html',
              value:
                '** REJECT ** DO NOT USE THIS CVE ID NUMBER. The Rejected CVE Record is a duplicate of CVE-2024-53981. Notes: All CVE users should reference CVE-2024-53981 instead of this CVE Record. All references and descriptions in this candidate have been removed to prevent accidental usage.<br>',
            },
          ],
          value:
            '** REJECT ** DO NOT USE THIS CVE ID NUMBER. The Rejected CVE Record is a duplicate of CVE-2024-53981. Notes: All CVE users should reference CVE-2024-53981 instead of this CVE Record. All references and descriptions in this candidate have been removed to prevent accidental usage.',
        },
      ],
      x_generator: {
        engine: 'Vulnogram 0.1.0-dev',
      },
    },
  },
};
