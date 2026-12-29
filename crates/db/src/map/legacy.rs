//! Evidence used only while undoing maps produced before anchored imports.
//! Never compare IDs across history tables or assume UTC time is commit order.
use super::{DbError, MapDb, MAP_SCHEMA_V1};
use rusqlite::{types::Value, Connection};
use std::collections::HashSet;
use std::path::Path;

#[cfg(test)]
mod guard_tests;

#[derive(Default)]
pub(super) struct Legacy {
    paired_anchors: HashSet<i64>,
    paired_claims: HashSet<i64>,
    prior_confirmations: HashSet<i64>,
    replay: Option<Replay>,
}

impl Legacy {
    pub(super) fn inspect(
        db: &Connection,
        batch: &str,
        replay: Option<(&Path, bool)>,
    ) -> Result<Self, DbError> {
        let mut result = Self::default();
        // An older import could write the claim, the anchor, or both. Require
        // a unique pair, even across re-used and already undone batches.
        // Creating the destination via carry in the same batch cannot
        // supply a competing upgrade. Allow only that earlier creation.
        // At an unchanged claim tier, 'upgrade' necessarily raised an anchor.
        // With multiple targets, require the first rise in BOTH histories.
        // Otherwise two writes at the same second can mimic a pair. On a
        // single target a repeated rise is also provable immediately after
        // a forced downgrade lowered both tiers together. There was no other
        // anchor where the old importer could have written just the claim.
        let mut stmt = db.prepare_cached(
            "WITH affected AS (
                SELECT entity_id FROM claim_history WHERE batch_id = ?1
                UNION SELECT entity_id FROM anchor_history WHERE batch_id = ?1
             )
             SELECT h.id, c.id FROM affected t
             JOIN claim_history c ON c.entity_id = t.entity_id
             JOIN anchor_history h ON h.entity_id = c.entity_id AND h.batch_id = c.batch_id
             WHERE c.action = 'import_upgrade' AND h.action = c.action
               AND c.agent_id = h.agent_id AND c.evidence_ref = h.evidence_ref
               AND c.recorded_at_utc = h.recorded_at_utc
               AND c.new_confidence = h.new_confidence
               AND c.prev_status = 'active' AND c.new_status = 'active'
               AND h.prev_status = 'active' AND h.new_status = 'active'
               AND h.prev_entity_id = h.entity_id AND h.prev_confidence < h.new_confidence
               AND NOT EXISTS (SELECT 1 FROM claim_history x WHERE x.entity_id = c.entity_id
                    AND x.batch_id = c.batch_id AND x.id != c.id)
               AND NOT EXISTS (SELECT 1 FROM anchor_history x WHERE x.entity_id = h.entity_id
                    AND x.batch_id = h.batch_id AND x.id != h.id
                    AND NOT (x.action = 'carry_over' AND x.id < h.id
                        AND x.build_id = h.build_id AND x.rva = h.rva
                        AND x.prev_entity_id IS NULL AND x.new_status = 'active'
                        AND x.new_confidence = h.prev_confidence))
               AND NOT EXISTS (SELECT 1 FROM claim_history u WHERE u.action = 'rollback'
                    AND u.batch_id = 'rollback:' || c.batch_id
                    AND u.evidence_ref = 'rollback_of_claim_history:' || c.id)
               AND NOT EXISTS (SELECT 1 FROM anchor_history u WHERE u.action = 'rollback'
                    AND u.batch_id = 'rollback:' || h.batch_id
                    AND u.evidence_ref = 'rollback_of_anchor_history:' || h.id)
               AND (c.prev_confidence = c.new_confidence OR (
                    c.prev_confidence < c.new_confidence
                    AND ((NOT EXISTS (SELECT 1 FROM claim_history x WHERE x.entity_id = c.entity_id
                        AND x.id < c.id AND x.new_confidence >= c.new_confidence)
                    AND NOT EXISTS (SELECT 1 FROM anchor_history x WHERE x.entity_id = h.entity_id
                        AND x.id < h.id AND x.new_confidence >= h.new_confidence))
                    OR (c.prev_confidence = h.prev_confidence
                        AND NOT EXISTS (SELECT 1 FROM anchor_history x WHERE x.entity_id = h.entity_id
                            AND (x.build_id != h.build_id OR x.rva != h.rva))
                        AND NOT EXISTS (SELECT 1 FROM build_anchors x WHERE x.entity_id = h.entity_id
                            AND (x.build_id != h.build_id OR x.rva != h.rva))
                        AND EXISTS (
                            SELECT 1 FROM claim_history d JOIN anchor_history a
                                ON d.entity_id = a.entity_id AND d.batch_id = a.batch_id
                            WHERE d.id = (SELECT MAX(id) FROM claim_history
                                          WHERE entity_id = c.entity_id AND id < c.id)
                              AND a.id = (SELECT MAX(id) FROM anchor_history
                                          WHERE entity_id = h.entity_id AND id < h.id)
                              AND d.action = 'import_force' AND a.action = 'import_force'
                              AND d.new_confidence = c.prev_confidence
                              AND a.new_confidence = h.prev_confidence
                              AND d.prev_confidence = c.new_confidence
                              AND a.prev_confidence = h.new_confidence
                              AND d.agent_id = a.agent_id AND d.evidence_ref = a.evidence_ref
                              AND d.recorded_at_utc = a.recorded_at_utc
                        )
                    ))
               ))",
        )?;
        let mut pairs = stmt.query([batch])?;
        while let Some(row) = pairs.next()? {
            result.paired_anchors.insert(row.get(0)?);
            result.paired_claims.insert(row.get(1)?);
        }
        // A final legacy set-name upgrade without an anchor write required
        // an already confirmed target. With only one such target left, an
        // earlier 'unchanged' promotion there is a prerequisite, not a veto.
        // Exclude rollbacks and other writers. In this restricted history the
        // only way to lower any confirmed anchor was import_force, which must
        // also lower a confirmed claim, impossible after the last claim write.
        let mut stmt = db.prepare_cached(
            "SELECT h.id FROM claim_history c
             JOIN anchor_history h ON h.entity_id = c.entity_id
             JOIN build_anchors b ON b.entity_id = h.entity_id
                 AND b.build_id = h.build_id AND b.rva = h.rva
             WHERE c.batch_id = ?1 AND c.action = 'upgrade' AND c.new_confidence = 30
               AND c.prev_confidence < 30 AND c.new_status = 'active'
               AND c.prev_status = 'active' AND c.prev_name = c.new_name
               AND c.prev_signature IS c.new_signature
               AND h.action = 'unchanged' AND h.prev_confidence < 30 AND h.new_confidence = 30
               AND b.status = 'active' AND b.confidence = 30
               AND NOT EXISTS (SELECT 1 FROM build_anchors x WHERE x.entity_id = h.entity_id
                    AND x.confidence = 30 AND (x.build_id != h.build_id OR x.rva != h.rva))
               AND NOT EXISTS (SELECT 1 FROM claim_history x WHERE x.entity_id = c.entity_id
                    AND (x.id > c.id OR (x.id != c.id AND x.batch_id = c.batch_id)))
               AND NOT EXISTS (SELECT 1 FROM anchor_history x WHERE x.entity_id = h.entity_id
                    AND (x.batch_id = c.batch_id OR x.action NOT IN
                        ('import_symbols','carry_over','unchanged','import_force')
                        OR (x.build_id = h.build_id AND x.rva = h.rva AND x.id > h.id)))
               AND (SELECT d.action FROM claim_history d WHERE d.entity_id = c.entity_id
                    AND d.id < c.id ORDER BY d.id DESC LIMIT 1) = 'import_force'",
        )?;
        for id in stmt.query_map([batch], |r| r.get::<_, i64>(0))? {
            result.prior_confirmations.insert(id?);
        }
        if let Some((path, confirm_order)) = replay {
            result.replay = Some(Replay::verify(db, batch, path, confirm_order)?);
        }
        Ok(result)
    }

    pub(super) fn paired(&self, anchor: i64) -> bool {
        self.paired_anchors.contains(&anchor)
    }

    pub(super) fn independent(&self, anchor: i64) -> bool {
        !self.paired(anchor) && !self.prior_confirmations.contains(&anchor)
            && !matches!(self.replay, Some(Replay::EarlierAnchor(id)) if id == anchor)
    }

    pub(super) fn unbound(&self, claim: i64, anchor: i64) -> bool {
        !self.paired_claims.contains(&claim)
            && !matches!(self.replay, Some(Replay::EarlierClaim(c, a)) if c == claim && a == anchor)
    }
}

// The caller supplies independent evidence of order by replaying the original
// ordered inputs into a separate, fresh map. This is an explicit trust decision.
// Only allow the one disputed relation; every other rollback guard still runs.
enum Replay {
    EarlierAnchor(i64),
    EarlierClaim(i64, i64),
}

fn conflict() -> DbError {
    DbError::Message("rollback conflict: legacy replay is incomplete, incompatible, or does not establish this batch as newest".into())
}

#[derive(Debug, PartialEq)]
struct Event {
    id: i64,
    batch: String,
    action: String,
    fields: Vec<Value>,
}

fn events(db: &Connection, sql: &str, entity: i64) -> Result<Vec<Event>, DbError> {
    let mut stmt = db.prepare(sql)?;
    let width = stmt.column_count();
    let rows = stmt.query_map([entity], |r| {
        Ok(Event {
            id: r.get(0)?,
            batch: r.get(1)?,
            action: r.get(2)?,
            fields: (3..width).map(|i| r.get(i)).collect::<rusqlite::Result<_>>()?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

const CLAIMS: &str = "SELECT id,batch_id,action,agent_id,evidence_ref,prev_name,new_name,
    prev_signature,new_signature,prev_confidence,new_confidence,prev_status,new_status
    FROM claim_history WHERE entity_id=?1 ORDER BY id LIMIT 3";
const ANCHORS: &str = "SELECT h.id,h.batch_id,h.action,h.agent_id,h.evidence_ref,
    b.pe_sha256,h.rva,h.prev_confidence,h.new_confidence,h.prev_status,h.new_status,
    h.prev_entity_id=h.entity_id
    FROM anchor_history h LEFT JOIN builds b USING(build_id)
    WHERE h.entity_id=?1 ORDER BY h.id LIMIT 5";
const LIVE: &str = "SELECT 0,'','',b.pe_sha256,a.rva,a.confidence,a.status,c.name,c.signature,
    c.confidence,c.status,e.kind FROM build_anchors a JOIN builds b USING(build_id)
    JOIN entities e USING(entity_id) JOIN entity_claims c USING(entity_id)
    WHERE a.entity_id=?1 ORDER BY b.pe_sha256,a.rva LIMIT 3";
// Replay has no mechanism to reconstruct note retractions. Other active notes
// on the affected entity must agree, including duplicate counts. Compare
// contents only in memory and never include private note text in the error.
const NOTES: &str = "SELECT 0,batch_id,'',agent_id,evidence_ref,confidence,body
    FROM notes WHERE entity_id=?1 AND status='active'
    ORDER BY batch_id,agent_id,evidence_ref,confidence,body";

// The reconstructed anchor sequence supplies the proposed order. Clock
// values may veto a contradiction within either map, never establish order
// or compare times between databases. Both histories use UTC seconds.
fn final_pair_tied(db: &Connection, entity: i64, order: &[Event]) -> Result<bool, DbError> {
    let mut stmt = db.prepare(
        "SELECT batch_id, recorded_at_utc,
                strftime('%Y-%m-%dT%H:%M:%SZ', recorded_at_utc, '+0 seconds')
         FROM (
             SELECT batch_id,recorded_at_utc FROM claim_history WHERE entity_id=?1
             UNION ALL
             SELECT batch_id,recorded_at_utc FROM anchor_history WHERE entity_id=?1
         )",
    )?;
    let mut rows = stmt.query([entity])?;
    let mut stamps: [Option<String>; 4] = [None, None, None, None];
    while let Some(row) = rows.next()? {
        let batch: String = row.get(0)?;
        let time: String = row.get(1)?;
        let canonical: Option<String> = row.get(2)?;
        let index = order.iter().position(|e| e.batch == batch).ok_or_else(conflict)?;
        if canonical.as_ref() != Some(&time)
            || stamps[index].as_ref().is_some_and(|prev| prev != &time)
        {
            return Err(conflict());
        }
        stamps[index] = Some(time);
    }
    if stamps.iter().any(Option::is_none) || stamps.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(DbError::Message(
            "rollback conflict: timestamps contradict the supplied legacy replay order, verify original inputs or restore a trusted backup".into(),
        ));
    }
    Ok(stamps[2] == stamps[3])
}

fn sole_entity(db: &Connection, batch: &str) -> Result<i64, DbError> {
    let mut stmt = db.prepare(
        "SELECT entity_id FROM claim_history WHERE batch_id=?1
         UNION SELECT entity_id FROM anchor_history WHERE batch_id=?1
         UNION SELECT entity_id FROM notes WHERE batch_id=?1 AND status='active' LIMIT 2",
    )?;
    let mut rows = stmt.query([batch])?;
    let id = rows.next()?.ok_or_else(conflict)?.get(0)?;
    if rows.next()?.is_some() {
        return Err(conflict());
    }
    Ok(id)
}

impl Replay {
    fn verify(db: &Connection, batch: &str, path: &Path, confirm_order: bool) -> Result<Self, DbError> {
        let mut copy = MapDb::open_readonly(path)?;
        let proof = copy.conn.transaction()?;
        let schema: String = proof.query_row(
            "SELECT value FROM map_meta WHERE key='map_schema'", [], |r| r.get(0),
        )?;
        if schema != MAP_SCHEMA_V1 {
            return Err(conflict());
        }
        let id = sole_entity(db, batch)?;
        let ref_id = sole_entity(&proof, batch)?;
        let live = events(db, LIVE, id)?;
        if live.len() != 2 || live != events(&proof, LIVE, ref_id)? {
            return Err(conflict());
        }
        if events(db, NOTES, id)? != events(&proof, NOTES, ref_id)? {
            return Err(DbError::Message(
                "rollback conflict: active notes do not match the legacy replay".into(),
            ));
        }

        // Supported missing-event history: create, carry, one independent
        // upgrade and one same-tier replacement, each with a distinct batch.
        let mut claims = events(db, CLAIMS, id)?;
        let mut anchors = events(db, ANCHORS, id)?;
        let reference = events(&proof, ANCHORS, ref_id)?;
        if claims.len() != 2 || anchors.len() != 3 || reference.len() != 4
            || !matches!(claims[0].action.as_str(), "create" | "import_symbols")
            || claims[1].action != "import_replace"
            || anchors[0].batch != claims[0].batch
            || anchors[1].action != "carry_over"
            || !matches!(anchors[2].action.as_str(), "unchanged" | "import_upgrade")
            || claims[1].fields[6..8] != [Value::Integer(30), Value::Integer(30)]
            || anchors[2].fields[4..6] != [Value::Integer(20), Value::Integer(30)]
        {
            return Err(conflict());
        }
        let changed = claims[1].batch.clone();
        let verified = anchors[2].batch.clone();
        let claim_id = claims[1].id;
        let anchor_id = anchors[2].id;
        let batches: HashSet<_> = anchors.iter().map(|a| a.batch.as_str())
            .chain([changed.as_str()]).collect();
        if batches.len() != 4 || reference[3].batch != batch
            || reference[0].batch != anchors[0].batch || reference[1].batch != anchors[1].batch
        {
            return Err(conflict());
        }
        // The original map lost one anchor write. If its final two events
        // tie, replaying a different order with a different confirmation
        // can yield the same stored history. Replay speed is irrelevant.
        let tied = final_pair_tied(db, id, &reference)?;
        final_pair_tied(&proof, ref_id, &reference)?;
        // Compare semantic payloads, including build hashes, locations,
        // signatures, agents and evidence. IDs and clocks are database-local.
        claims[1].action = "import_replace_anchored".into();
        anchors[2].action = "confirm_existing".into();
        let mut proof_claims = events(&proof, CLAIMS, ref_id)?;
        for row in claims.iter_mut().chain(&mut proof_claims) {
            row.id = 0;
        }
        if claims != proof_claims {
            return Err(conflict());
        }
        let mut projected: Vec<Event> = Vec::new();
        for mut event in reference {
            if event.batch == changed {
                let prior = projected.iter().rev()
                    .find(|p| p.fields[2..4] == event.fields[2..4])
                    .ok_or_else(conflict)?;
                if event.action != "import_claim" || event.fields[..2] != claims[1].fields[..2]
                    || event.fields[4..6] != [Value::Integer(30), Value::Integer(30)]
                    || prior.fields[5] != event.fields[4]
                    || prior.fields[7] != Value::Text("active".into())
                    || event.fields[6] != prior.fields[7] || event.fields[7] != prior.fields[7]
                    || event.fields[8] != Value::Integer(1)
                {
                    return Err(conflict());
                }
            } else {
                event.id = 0;
                projected.push(event);
            }
        }
        for row in &mut anchors {
            row.id = 0;
        }
        if projected != anchors {
            return Err(conflict());
        }
        if tied && !confirm_order {
            return Err(DbError::Message(
                "rollback conflict: the last two legacy operations share a timestamp. Restore a trusted backup or independently verify the original commands and order before using --confirm-legacy-order on a copy".into(),
            ));
        }
        if batch == changed {
            Ok(Self::EarlierAnchor(anchor_id))
        } else if batch == verified {
            Ok(Self::EarlierClaim(claim_id, anchor_id))
        } else {
            Err(conflict())
        }
    }
}
