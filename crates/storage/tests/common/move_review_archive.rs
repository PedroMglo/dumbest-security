use ds_domain::{
    file_objects::{
        history::{Capture, Entry, FileObservation, Page, Position},
        move_review::{
            storage::{Store, PAGE_SIZE},
            Assessment, Destination, RelativeLocation, Review,
        },
    },
    snapshot::Profile,
    RunId,
};

pub fn fixture(origin_complete: bool) -> Review {
    let capture = |sequence, complete| Capture {
        sequence,
        completed_at: format!("2099-06-0{sequence}T00:00:00Z"),
        complete,
        profile_registry_version: 4,
        candidates: 2,
    };
    let position = |ordinal| Position {
        ordinal,
        profile: Profile::Dotenv,
    };
    let matched = |sequence| Entry {
        capture: capture(sequence, true),
        location: None,
        object: FileObservation::Matched {
            position: position(1),
            same_path: false,
            metadata_changed: false,
            modified_time_changed: Some(false),
            version_metadata_changed: None,
        },
        membership: None,
    };
    Review::new(
        Page::from_window(
            capture(1, origin_complete),
            position(0),
            3,
            1,
            vec![matched(2), matched(3)],
        )
        .unwrap(),
        Destination {
            capture: capture(3, true),
            position: position(1),
        },
        vec![
            Some(RelativeLocation::Other),
            Some(RelativeLocation::Destination),
        ],
    )
    .unwrap()
}

pub fn exercise<S: Store>(catalog: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let id = |offset: usize| RunId::parse(&(9201 + offset).to_string()).unwrap();
    let first = id(0);
    let reviewed = fixture(true);
    let partial = fixture(false);
    assert!(catalog.read_move_review(&first).unwrap().is_none());
    catalog.put_move_review(&first, &reviewed).unwrap();
    catalog.put_move_review(&first, &reviewed).unwrap();
    assert!(catalog.put_move_review(&first, &partial).is_err());
    assert_eq!(catalog.read_move_review(&first).unwrap().unwrap(), reviewed);
    for offset in 1..=PAGE_SIZE {
        catalog.put_move_review(&id(offset), &partial).unwrap();
    }

    let page = catalog.list_move_reviews(None).unwrap();
    assert_eq!(page.runs.len(), PAGE_SIZE);
    let summary = &page.runs[0];
    assert_eq!(summary.run, first.as_str());
    assert_eq!(summary.assessment, Assessment::ObservedThroughout);
    assert_eq!(summary.observations, 2);
    assert_eq!(summary.origin_capture, 1);
    assert_eq!(summary.origin_ordinal, 0);
    assert_eq!(summary.destination_capture, 3);
    assert_eq!(summary.destination_ordinal, 1);
    assert_eq!(page.runs[1].assessment, Assessment::GapsInRecordedEvidence);
    let cursor = RunId::parse(&page.next_after.unwrap()).unwrap();
    assert_eq!(cursor, id(PAGE_SIZE - 1));
    let tail = catalog.list_move_reviews(Some(&cursor)).unwrap();
    assert_eq!(tail.runs.len(), 1);
    assert_eq!(tail.runs[0].run, id(PAGE_SIZE).as_str());
    assert!(tail.next_after.is_none());
}
