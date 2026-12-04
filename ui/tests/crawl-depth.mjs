// Render the production Site Map with current and legacy persisted job shapes.
import assert from "node:assert/strict";
import { createServer } from "vite";
import { createSSRApp } from "vue";
import { renderToString } from "vue/server-renderer";

const server = await createServer({
  optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, ws: false },
});
try {
  const { default: SiteMapView } = await server.ssrLoadModule("/src/components/SiteMapView.vue");
  const render = (job, extraJobs = []) => renderToString(createSSRApp(SiteMapView, {
    client: {}, projectId: "test", projectFindings: null, refreshTick: 0,
    quickscanJobs: [...extraJobs, { id: "first", project_id: "test", created_at_ms: 0, operation: "crawl", mode: "crawl", engine: "static",
      audit_level: "passive", status: "completed", max_depth: 3, depth_reached: 2,
      passive_check_coverage: [], ...job }],
  }));

  const foreignJob = { id: "foreign", project_id: "elsewhere", seed_url: "https://other.invalid/" };
  const observed = await render({ pages_by_depth: [2, 0, 1] }, [foreignJob]);
  assert.match(observed, /Follow latest update/);
  assert.doesNotMatch(observed, /other\.invalid/);
  assert.match(observed, /Pages by crawl depth/);
  assert.doesNotMatch(observed, /Branch starting URLs supplied/);
  const knownBranch = await render({ branch_path_prefix: "/section", branch_start_url_count: 4, pages_by_depth: [4] });
  assert.match(knownBranch, /Branch starting URLs supplied: 4\. Starting URLs are at depth 0/);
  const report = observed.match(/<details[^>]*crawl-depth-report[\s\S]*?<\/details>/)[0];
  const cells = Array.from(report.matchAll(/<td\b[^>]*>(\d+)<\/td>/g), match => Number(match[1]));
  assert.deepEqual(cells, [0, 2, 1, 0, 2, 1]);
  assert.doesNotMatch(report, /in History/);
  assert.doesNotMatch(report, /HTTP responses by status/);
  assert.match(observed, /No job rate limit recorded/);
  assert.match(await render({ requests_per_second: null }), /No job rate limit recorded/);
  assert.match(await render({ requests_per_second: 0.1 }), /Job rate limit 0\.1 req\/s/);
  assert.doesNotMatch(observed, /Captured responses/);
  const wide = {
    pages_by_depth: [55],
    page_samples_by_depth: [Array.from({ length: 8 }, (_, n) => ({ exchange_id: String(n), sequence_num: n + 1 }))],
  };
  assert.match(await render(wide), /This report retained 8 of 55 requests/);
  assert.doesNotMatch(await render(wide), /Browse 55 saved requests/);
  assert.match(await render({ ...wide, indexed_pages_by_depth: [55] }), /Browse 55 saved requests/);
  assert.match(await render({ ...wide, indexed_pages_by_depth: [3] }), /3 of 55 captures indexed/);
  assert.match(await render({ ...wide, indexed_pages_by_depth: [3] }), /Browse 3 saved requests/);
  assert.match(await render({ ...wide, status: "running", indexed_pages_by_depth: [55] }), /Showing the first 8 requests/);
  const small = {
    pages_by_depth: [1],
    page_samples_by_depth: [[{ exchange_id: "single", sequence_num: 15 }]],
    indexed_pages_by_depth: [1],
  };
  assert.match(await render(small), /Browse 1 saved request</);
  assert.doesNotMatch(await render({ ...small, indexed_pages_by_depth: [0] }), /Browse \d+ saved request/);
  assert.doesNotMatch(await render({ ...small, status: "running" }), /Browse \d+ saved request/);
  const breakdown = await render({ pages_by_depth: [], metadata_responses: { discovery: 1, other: 0 } });
  assert.match(breakdown, /Only metadata responses have been captured/);
  assert.doesNotMatch(breakdown, /depth 0\/3/);
  assert.match(await render({ pages_by_depth: [], metadata_responses: { discovery: 0, other: 0 } }),
    /No navigation page response has been captured/);
  assert.match(breakdown, /navigation pages 0/);
  assert.match(breakdown, /discovery metadata 1/);
  assert.match(breakdown, /other metadata 0/);
  assert.doesNotMatch(breakdown, /security-metadata-evidence/);
  const security = await render({ pages_by_depth: [], metadata_responses: { discovery: 6, other: 2 }, security_metadata_samples: [
    { exchange_id: "stored", path: "/.well-known/security.txt", status_code: null },
  ] });
  assert.match(security, /1 of 2 captured/);
  assert.match(security, /Open saved response for \/\.well-known\/security\.txt in History/);
  assert.match(security, /No parsed status/);
  const statuses = await render({ pages_by_depth: [4, 0, 1],
    http_status_counts_by_depth: [{ 200: 2, 403: 1, unavailable: 1 }, {}, { 404: 1 }] });
  assert.match(statuses, /HTTP responses by status/);
  assert.match(statuses, /200 × 2, 403 × 1, No parsed status × 1/);
  assert.match(statuses, /404 × 1/);
  const withSample = await render({ pages_by_depth: [1], page_samples_by_depth: [[{ exchange_id: "saved", sequence_num: 41 }]] });
  assert.match(withSample, /Open request #41 at depth 0 in History/);
  for (const job of [{}, { pages_by_depth: [] }]) {
    const legacy = await render(job);
    assert.match(legacy, /depth limit 3/);
    assert.match(legacy, /No page depth counts recorded/);
    assert.doesNotMatch(legacy, /depth 0\/3/);
  }
  const legacyCoverage = await render({ operation: "selected_audit", passive_check_coverage: [
    { check_id: "passive.security_headers", responses_inspected: 1, findings_created: 1 },
  ] });
  assert.match(legacyCoverage, /Individual response samples unavailable/);
  assert.doesNotMatch(legacyCoverage, /0 signals/);
  const legacySample = await render({ operation: "selected_audit", passive_check_coverage: [
    { check_id: "passive.security_headers", recent_responses: [{ exchange_id: "legacy" }] },
  ] });
  assert.doesNotMatch(legacySample, /Page header checks|Not applicable/);
  assert.match(legacySample, /Inspect legacy/);
  const selected = await render({ operation: "selected_audit", pages_by_depth: [] });
  assert.doesNotMatch(selected, /Pages by crawl depth|Job rate limit/);
  assert.match(selected, /Stored responses only/);
  assert.doesNotMatch(legacySample, /Enforced CSP checks/);
  const olderHeaders = await render({ operation: "selected_audit", passive_check_coverage: [
    { check_id: "passive.security_headers", recent_responses: [
      { exchange_id: "old-headers", page_header_checks: { missing_csp: false,
        missing_clickjacking_protection: false, missing_x_content_type_options: true } },
    ] },
  ] });
  assert.match(olderHeaders, /Page header checks/);
  assert.doesNotMatch(olderHeaders, /Enforced CSP checks/);
  const { default: ScannerView } = await server.ssrLoadModule("/src/components/ScannerView.vue");
  const records = ["first", "second", "unrelated"].map(id => ({
    id, project_id: "test", title: "Title " + id, severity: "low", created_at_ms: 1,
  }));
  const renderFindings = report => renderToString(createSSRApp(ScannerView, {
    projectId: "test", client: {}, findings: records, report,
  }));
  const mixed = await renderFindings({
    id: "example", project_id: "test", findings_count: 3,
    passive_check_coverage: [{ finding_ids: ["first"] }], audit_check_coverage: [{ finding_ids: ["second", "second"] }],
  });
  assert.match(mixed, /Title first/);
  assert.match(mixed, /Title second/);
  assert.doesNotMatch(mixed, /Title unrelated/);
  assert.match(mixed, /Linked findings in this report · 2 of 3/);
  const olderReport = await renderFindings({ id: "legacy", project_id: "test", findings_count: 1,
    passive_check_coverage: [{ findings_created: 1, recent_responses: [{ exchange_id: "old" }] }] });
  assert.match(olderReport, /Linked findings in this report · 0 of 1/);
  assert.doesNotMatch(olderReport, /Title (first|second|unrelated)/);
  assert.match(olderReport, /disabled[^>]*>JSON</);
  const emptyScan = { id: "zero", project_id: "test", findings_count: 0, mode: "crawl", status: "failed" };
  const emptyReport = await renderFindings(emptyScan);
  assert.match(emptyReport, /Scan status failed/);
  assert.doesNotMatch(emptyReport, /disabled[^>]*>JSON</);
  assert.match(await renderFindings({ ...emptyScan, project_id: "another" }), /disabled[^>]*>JSON</);
  const savedDepth = { ...emptyScan, ...small };
  const savedHtml = await renderFindings(savedDepth);
  const stopped = { ...savedDepth, status: "incomplete", error_text: "loopback <private>" };
  assert.match(await renderFindings(stopped), /Stop reason · loopback &lt;private&gt;/);
  assert.doesNotMatch(await renderFindings({ ...stopped, project_id: "another" }), /loopback/);
  assert.match(savedHtml, /Pages by crawl depth/);
  assert.match(savedHtml, /Open request #15 at depth 0 in History/);
  assert.match(savedHtml, /Browse 1 saved request/);
  assert.match(emptyReport, /No page depth counts recorded/);
  for (const other of [{ ...savedDepth, project_id: "another" }, { ...savedDepth, operation: "selected_audit" }, null]) {
    assert.doesNotMatch(await renderFindings(other), /Pages by crawl depth|Open request #15/);
  }
  assert.match(await render(emptyScan), /Open crawl report/);
  assert.doesNotMatch(await render({ ...emptyScan, status: "running" }), /Open crawl report/);
  console.log("Site Map shows populated depths, empty and legacy job records, and omits depth for selected audits.");
} finally {
  await server.close();
}
