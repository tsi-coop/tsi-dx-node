#!/usr/bin/env python3
"""Join the spec's unit-test list with the surefire results.

usage: make_test_report.py <DX-NODE-UNIT-TESTS.md> > test-report.md   (run `mvn test` first)

A spec test counts as covered when a test method names its id in the Javadoc directly above it, or a test class
names it in its class Javadoc (every method of the class then counts), or it is in MAPPED below. Status is taken
from target/surefire-reports. A test with no coverage is NOT-COVERED-YET with the reason given in NOT_COVERED.
"""
import glob, re, sys, xml.etree.ElementTree as ET

MAPPED = {  # spec id -> [(class, method)]  (untagged tests that cover it)
 'UT-REG-16': [('RegistryClientTest', 'registry_productionNodeRefusesTestSnapshot')],
 'UT-REG-17': [('RegistryClientTest', 'registry_duplicateNodeId_orCmId_orDomain_isRefused')],
 'UT-REG-18': [('RegistryClientTest', 'registry_roleSpecificFields_areEnforced'), ('RegistryClientTest', 'registry_dfWithoutIntermediary_isRefused')],
 'UT-REG-19': [('RegistryClientTest', 'registry_referencesMustResolve')],
 'UT-REG-20': [('RegistryClientTest', 'registry_successorOnActive_orRetiredWithoutJwksUri_isRefused')],
 'UT-REG-21': [('RegistryClientTest', 'registry_everyCmNeedsAMatchingEntriesItem')],
 'UT-REG-22': [('RegistryClientTest', 'registry_validityOver24Hours_isRefused')],
 'UT-REG-23': [('RegistryClientTest', 'registry_olderOrEqualSequence_isRefused')],
 'UT-REG-24': [('RegistryClientTest', 'registry_issuedInTheFuture_isRefused')],
 'UT-REG-25': [('RegistryClientTest', 'registry_retiringCm_isStillServed')],
 'UT-AUD-02': [('RegistryClientTest', m) for m in ('registry_testKeyIdsWithTestEnvironment_areAccepted','registry_productionSnapshotWithRealKeyIds_isAccepted','registry_testKeyIdInProductionSnapshot_isRefused','registry_realKeyIdInTestSnapshot_isRefused')],
 'UT-PRT-04': [('EnvelopeTest', m) for m in ('envelope_validMessage_isAccepted','envelope_missingOrWrongFields_areRefused','envelope_unknownFieldWithoutAPack_isRefused','envelope_pack_supportedAllowsExtensionFields_unsupportedIsAnswered_ERR_EXTENSION_UNSUPPORTED')],
 'UT-ROL-12': [('RoleLockTest', '*'), ('NodeRuntimeTest', 'gates_send_followsTheRolePolicy'), ('NodeRuntimeTest', 'gates_receive_judgesTheVerifiedSignerByTheRegistryRole'), ('NodeRuntimeTest', 'gates_invitee_mustBeANonCmRegistryNode')],
 'UT-AUD-05': [('AuditExportTest', 'payloadsAreNeverExported')],
 'UT-AUD-06': [('RegistryClientTest', 'registry_productionNodeRefusesTestSnapshot')],
 'UT-PRT-10': [('NodeRuntimeTest', 'config_modeIsRequired_andHttpIsTestOnly'), ('NodeRuntimeTest', 'peerBaseUrl_usesTheConfiguredScheme_overTheRegistryHost')],
 'UT-PRT-09': [('EnvelopeTest', 'governance_piiRules_applyInsidePayload_ofADataLegMessage'), ('RoleLockTest', 'noPii_fieldOutsideTheSchema_isRefusedAtACm')],
 'UT-ART-11': [('EnvelopeTest', 'dpdpArtefacts_carriesTheJwsUnchanged_throughGovernance')],
 'UT-REL-10': [('ResponderAuthTest', 'aSignedCallVerifies'), ('ResponderAuthTest', 'wrongSecretBodyOrContractIsRefused'), ('ResponderAuthTest', 'missingOrMalformedHeadersAreRefused')],
 'UT-KEY-02': [('NodeKeysTest', 'thePublishedJwksHoldsNoPrivateMaterial'), ('NodeKeysTest', 'artefactKeysSurviveARestart')],
 'UT-KEY-03': [('PeerAuthClockTest', 'peerAuth_validSignature_isAccepted'), ('EcIdentityTest', 'ecCertificate_matchesItsPrivateKey_andNotAnotherOne')],
 'UT-AUD-03': [('RegistryClientTest', 'registry_testNodeRefusesProductionSnapshot'), ('NodeRuntimeTest', 'gates_withNoRegistryConfigured_everythingIsRefused')],
 'UT-PRT-05': [('PeerAuthClockTest', 'peerAuth_strayDpdpHeaders_areIgnored_neverTrusted')],
 'UT-PRT-11': [('DeadlineAndTraceTest', 'anotherNodesBudget_isTurnedIntoThisNodesOwnDeadline'), ('DeadlineAndTraceTest', 'trace_isKeptAsGiven_orMadeWhenAbsent_andRefusedWhenMalformed'), ('EnvelopeTest', 'envelope_unknownFieldWithoutAPack_isRefused')],
}
NOT_COVERED = {
 'UT-PRO-11': 'auto-accept of an approved template is not built; waits for the author\'s first profile',
 'UT-ART-09': 'not built: an artefact signature check does not yet trigger a registry refresh on an unknown kid (an unknown kid is refused, JwsTest)',
 'UT-REL-05': 'per-process ordering only (known limit); no cross-retry ordering test',
 'UT-REL-11': 'the node records and replays a completed sync call by idempotency key (checked live) but there is no unit test yet',
 'UT-KEY-04': 'Phase 4 (C13): private keys are plain PEM until then',
 'UT-AUD-04': 'the console banner is on the manual checklist (no UI tests); the export carries the node mode and is tested',
 'UT-TLS-01': 'Phase 4 (C13/C14): mTLS at the connector',
 'UT-TLS-02': 'Phase 4 (C13/C14): mTLS at the connector',
 'UT-TLS-03': 'Phase 4 (C13/C14): mTLS at the connector',
 'UT-AUD-01': 'depends on a spec-side deliverable that does not exist yet: the trace schema (author supplies it before Phase 2; spec gate item 1 excepts it). The export is the provisional 0.4-provisional format',
 'UT-REL-12': 'reclassified, approved by the maintainer and the spec author: not Gate for the node, because the handlers belong to the application; moved to the reference application and demo (GAPS A17). The parts the node owns are tested: a transfer stored twice is one arrival, a request id is used once, a resend twice has one effect',
 'UT-REG-10': 'address-level successor routing is deferred (spec decision D8); the test is written and @Disabled',
}

PASS_NOTES = {
 'UT-ART-12': 'narrowed by the spec author to the artefact layer: 22 of 25 valid bundles (the 3 fiduciary-issued ones are out of scope) and the 22 invalid vectors expecting SIG, PCA, EVT, STA or RCP ids; needs the spec checkout (-Dconformance.dir); the explicit file list is still to be agreed',
 'UT-ART-10': '`artefact/ChainVerifier`: event chain, state path, receipt chain, signatures',
}

root = '/'.join(__file__.split('/')[:-3]) or '.'
results = {}
for p in glob.glob('target/surefire-reports/TEST-*.xml'):
    for tc in ET.parse(p).getroot().iter('testcase'):
        cls = tc.get('classname').split('.')[-1]
        st = 'FAIL' if (tc.find('failure') is not None or tc.find('error') is not None) else ('SKIPPED' if tc.find('skipped') is not None else 'PASS')
        results[(cls, tc.get('name').split('(')[0])] = st
methods_of = {}
for (c, m) in results: methods_of.setdefault(c, []).append(m)

cov = {}
for f in glob.glob('test/java/**/*Test.java', recursive=True) + glob.glob('core/test/java/**/*Test.java', recursive=True):
    cls = f.split('/')[-1][:-5]
    src = open(f).read()
    first = re.search(r'\n\s*(public )?(final )?class ', src)
    head = src[:first.start()] if first else ''
    for i in set(re.findall(r'UT-[A-Z]+-\d+', head)):
        cov.setdefault(i, []).extend((cls, m) for m in methods_of.get(cls, []) if not m.startswith(('start','setUp','restore','stop','exec','db','clean','keys','refused','webhook')) or m == 'webhook')
    for m in re.finditer(r'/\*\*(.*?)\*/\s*(?:@\w+(?:\([^\n]*\))?\s*)*(?:public |private )?(?:static )?void (\w+)\(', src[len(head):], re.S):
        for i in set(re.findall(r'UT-[A-Z]+-\d+', m.group(1))):
            cov.setdefault(i, []).append((cls, m.group(2)))
for i, v in MAPPED.items(): cov.setdefault(i, []).extend(v)

rows = []
for l in open(sys.argv[1]):
    c = [x.strip() for x in l.strip().strip('|').split('|')]
    if re.fullmatch(r'UT-[A-Z]+-\d+', c[0]):
        tier = 'Gate' if 'Gate' in c and not any(x.startswith('Not Gate') for x in c) else ('Not Gate' if any(x.startswith('Not Gate') for x in c) else '')
        rows.append((c[0], c[1], 'Not Gate (moved to the reference application)' if c[0] == 'UT-REL-12' else tier))
out = []; n = {'PASS': 0, 'FAIL': 0, 'NOT-COVERED-YET': 0}
for i, name, tier in rows:
    sts = [results.get(k) for k in dict.fromkeys(x for cm in cov.get(i, []) for x in ([(cm[0], mm) for mm in methods_of.get(cm[0], []) if mm not in ('start','setUp','restore','stop','exec','db','clean','insertNode','keys','refused','seed','webhook')] if cm[1] == '*' else [cm]))]
    sts = [s for s in sts if s]
    if i in NOT_COVERED and (not sts or 'SKIPPED' in sts and 'PASS' not in sts): st = 'NOT-COVERED-YET'
    elif not sts: st = 'NOT-COVERED-YET'
    elif 'FAIL' in sts: st = 'FAIL'
    elif all(s == 'SKIPPED' for s in sts): st = 'NOT-COVERED-YET'
    else: st = 'PASS'
    n[st] += 1
    note = NOT_COVERED.get(i, '') if st == 'NOT-COVERED-YET' or i in ('UT-REL-12',) else PASS_NOTES.get(i, '')
    out.append(f'| {i} | {name} | {tier} | {st} | {note} |')
print('# Unit test report\n')
print(f"Generated from `mvn test` (surefire) joined with the spec's `DX-NODE-UNIT-TESTS.md`. "
      f"{len(rows)} spec tests: **{n['PASS']} PASS, {n['FAIL']} FAIL, {n['NOT-COVERED-YET']} NOT-COVERED-YET.** "
      f"Total JUnit methods run: {len(results)}.\n")
gate_nc = [r[0] for r, o in zip(rows, out) if r[2] == 'Gate' and 'NOT-COVERED-YET' in o.split('|')[4]]
gate_n = sum(1 for r in rows if r[2] == 'Gate')
print(f"Gate tests: {gate_n}; not covered: {len(gate_nc)} ({', '.join(gate_nc) or 'none'}).\n")
print('| Id | Test | Tier | Result | Note |\n|---|---|---|---|---|')
print('\n'.join(out))
