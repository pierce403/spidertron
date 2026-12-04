//! Move retained Quickscan reports together with the exchanges that their depth links identify.
use crate::{ProjectStore, StoreError, StoreResult};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub fn quickscan_jobs_key(project_id: &str) -> String {
    format!("quickscan_jobs:{project_id}")
}

pub(crate) struct ReportMigration {
    previous: Option<String>,
    existing: Vec<Value>,
    jobs: Vec<Value>,
    legacy_count: usize,
    // Only retain sequences for exchanges referenced by the saved reports.
    sequences: HashMap<String, Option<i64>>,
    captures: Vec<(String, u32, String)>,
}

fn invalid(message: &str) -> StoreError {
    StoreError::InvalidQuery(format!("saved Quickscan reports: {message}"))
}

fn records(json: &str) -> StoreResult<Vec<Value>> {
    serde_json::from_str(json).map_err(|_| invalid("expected an array of report records"))
}

impl ReportMigration {
    pub(crate) fn prepare(
        src: &dyn ProjectStore,
        src_project: &str,
        dst: &dyn ProjectStore,
        dst_project: &str,
        taken_ids: &mut Option<HashSet<String>>,
    ) -> StoreResult<Option<Self>> {
        let raw = src.get_meta(&quickscan_jobs_key(src_project))?;
        let mut jobs = records(raw.as_deref().unwrap_or("[]"))?;
        let legacy_count = jobs.len();
        for (id, json) in src.crawl_reports(src_project, false)? {
            let job: Value = serde_json::from_str(&json).map_err(|_| invalid("invalid stored report JSON"))?;
            if job["id"].as_str() != Some(id.as_str()) || job["status"].as_str().is_none() {
                return Err(invalid("invalid stored report identity or status"));
            }
            jobs.push(job);
        }
        if jobs.is_empty() {
            return Ok(None);
        }
        let key = quickscan_jobs_key(dst_project);
        let previous = dst.get_meta(&key)?;
        let existing = records(previous.as_deref().unwrap_or("[]"))?;
        // The runtime addresses in-memory jobs by ID across all projects.
        let ids = match taken_ids {
            Some(ids) => ids,
            None => {
                let mut ids = HashSet::new();
                for project in dst.list_projects()? {
                    ids.extend(dst.crawl_reports(&project.id, false)?.into_iter().map(|(id, _)| id));
                    if let Some(json) = dst.get_meta(&quickscan_jobs_key(&project.id))? {
                        // The runtime also ignores an unreadable unrelated project list.
                        if let Ok(jobs) = records(&json) {
                            ids.extend(
                                jobs.iter()
                                    .filter_map(|job| job["id"].as_str().map(str::to_owned)),
                            );
                        }
                    }
                }
                taken_ids.insert(ids)
            }
        };
        let mut sequences = HashMap::new();
        let mut captures = Vec::new();
        for job in &mut jobs {
            if job["project_id"].as_str() != Some(src_project) {
                return Err(invalid("source record has an unexpected project ID"));
            }
            let id = job["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| invalid("missing job ID"))?;
            if !ids.insert(id.to_owned()) {
                return Err(StoreError::Conflict(format!(
                    "duplicate Quickscan job {id}"
                )));
            }
            if let Some(levels) = job.get("page_samples_by_depth") {
                for level in levels
                    .as_array()
                    .ok_or_else(|| invalid("invalid sample levels"))?
                {
                    for sample in level
                        .as_array()
                        .ok_or_else(|| invalid("invalid sample list"))?
                    {
                        let exchange = sample["exchange_id"]
                            .as_str()
                            .ok_or_else(|| invalid("missing sample exchange ID"))?;
                        sequences.insert(exchange.to_owned(), None);
                    }
                }
            }
            if let Some(levels) = job["indexed_pages_by_depth"].as_array() {
                for depth in 0..levels.len() {
                    let depth = u32::try_from(depth).map_err(|_| invalid("depth out of range"))?;
                    let mut after = 0;
                    loop {
                        let page = src.list_crawl_captures(src_project, id, depth, after, 256)?;
                        let len = page.len();
                        for capture in page {
                            after = capture.sequence_num;
                            sequences.insert(capture.exchange_id.clone(), None);
                            captures.push((id.to_owned(), depth, capture.exchange_id));
                        }
                        if len < 256 {
                            break;
                        }
                    }
                }
            }
            job["project_id"] = dst_project.into();
        }
        Ok(Some(Self {
            previous,
            existing,
            jobs,
            legacy_count,
            sequences,
            captures,
        }))
    }

    pub(crate) fn record_exchange(&mut self, id: &str, sequence: i64) {
        if let Some(slot) = self.sequences.get_mut(id) {
            *slot = Some(sequence);
        }
    }

    pub(crate) fn finish(
        mut self,
        dst: &dyn ProjectStore,
        project: &str,
    ) -> StoreResult<(usize, usize)> {
        for job in &mut self.jobs {
            if let Some(levels) = job
                .get_mut("page_samples_by_depth")
                .and_then(Value::as_array_mut)
            {
                for level in levels {
                    if let Some(samples) = level.as_array_mut() {
                        samples.retain_mut(|sample| {
                            let sequence = sample["exchange_id"]
                                .as_str()
                                .and_then(|id| self.sequences.get(id))
                                .copied()
                                .flatten();
                            if let Some(sequence) = sequence {
                                sample["sequence_num"] = sequence.into();
                            }
                            sequence.is_some()
                        });
                    }
                }
            }
        }
        let mut rows = Vec::with_capacity(self.captures.len());
        for (job, depth, exchange) in self.captures {
            let sequence = self
                .sequences
                .get(&exchange)
                .copied()
                .flatten()
                .ok_or_else(|| invalid("an indexed capture disappeared during migration"))?;
            rows.push((job, depth, sequence));
        }
        let counts = (self.jobs.len(), rows.len());
        let snapshots: Vec<_> = self.jobs.drain(self.legacy_count..).map(|job| {
            // Identity and status were validated during preparation.
            (job["id"].as_str().unwrap().to_owned(), job["status"].as_str().unwrap().to_owned(), job.to_string())
        }).collect();
        self.existing.extend(self.jobs);
        let json =
            serde_json::to_string(&self.existing).map_err(|_| invalid("serialization failed"))?;
        dst.save_migrated_crawl_report_rows(project, self.previous.as_deref(), &json, &snapshots, &rows)?;
        Ok(counts)
    }
}
