use aegis_zero::admission::{AdmissionConfig, AdmissionController, AdmissionError};
use std::time::Duration;

fn config() -> AdmissionConfig {
    AdmissionConfig {
        max_in_flight: 2,
        max_sources: 8,
        per_source_burst: 2,
        refill_interval: Duration::from_secs(60),
        source_idle_timeout: Duration::from_secs(300),
        max_source_id_len: 64,
    }
}

#[test]
fn global_concurrency_is_bounded_and_released_on_drop() {
    let controller = AdmissionController::new(config()).expect("valid config");
    let first = controller.try_acquire("client-a").expect("first permit");
    let second = controller.try_acquire("client-b").expect("second permit");
    assert_eq!(controller.active_count(), Ok(2));
    assert_eq!(
        controller.try_acquire("client-c").err(),
        Some(AdmissionError::AtCapacity)
    );
    drop(first);
    assert_eq!(controller.active_count(), Ok(1));
    let third = controller.try_acquire("client-c").expect("released slot");
    assert_eq!(controller.active_count(), Ok(2));
    drop((second, third));
    assert_eq!(controller.active_count(), Ok(0));
}

#[test]
fn per_source_burst_is_enforced() {
    let mut limits = config();
    limits.max_in_flight = 3;
    let controller = AdmissionController::new(limits).expect("valid config");
    let first = controller.try_acquire("same-client").expect("first token");
    let second = controller.try_acquire("same-client").expect("second token");
    assert_eq!(
        controller.try_acquire("same-client").err(),
        Some(AdmissionError::RateLimited)
    );
    drop((first, second));
}

#[test]
fn source_table_is_bounded() {
    let mut bounded = config();
    bounded.max_sources = 2;
    let controller = AdmissionController::new(bounded).expect("valid config");
    let first = controller.try_acquire("client-a").expect("first source");
    let second = controller.try_acquire("client-b").expect("second source");
    assert_eq!(controller.tracked_source_count(), Ok(2));
    drop((first, second));
    assert_eq!(
        controller.try_acquire("client-c").err(),
        Some(AdmissionError::SourceTableFull)
    );
}

#[test]
fn invalid_sources_and_configuration_are_rejected() {
    let mut invalid = config();
    invalid.max_in_flight = 0;
    assert_eq!(
        AdmissionController::new(invalid).err(),
        Some(AdmissionError::InvalidConfiguration)
    );
    let controller = AdmissionController::new(config()).expect("valid config");
    assert_eq!(
        controller.try_acquire("").err(),
        Some(AdmissionError::InvalidSource)
    );
    assert_eq!(
        controller.try_acquire(&"x".repeat(65)).err(),
        Some(AdmissionError::InvalidSource)
    );
}

#[test]
fn cloned_controllers_share_limits() {
    let mut limits = config();
    limits.max_in_flight = 3;
    let controller = AdmissionController::new(limits).expect("valid config");
    let clone = controller.clone();
    let first = controller.try_acquire("client-a").expect("first permit");
    let second = clone.try_acquire("client-a").expect("second permit");
    assert_eq!(
        clone.try_acquire("client-a").err(),
        Some(AdmissionError::RateLimited)
    );
    assert_eq!(controller.active_count(), Ok(2));
    drop((first, second));
    assert_eq!(clone.active_count(), Ok(0));
}


#[test]
fn concurrent_acquisitions_never_exceed_global_capacity() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    };
    use std::thread;

    const WORKERS: usize = 24;
    const CAPACITY: usize = 4;

    let mut limits = config();
    limits.max_in_flight = CAPACITY;
    limits.max_sources = WORKERS;
    limits.per_source_burst = 1;

    let controller = AdmissionController::new(limits).expect("valid config");
    let barrier = Arc::new(Barrier::new(WORKERS + 1));
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::with_capacity(WORKERS);

    for index in 0..WORKERS {
        let controller = controller.clone();
        let barrier = Arc::clone(&barrier);
        let accepted = Arc::clone(&accepted);
        threads.push(thread::spawn(move || {
            let source = format!("worker-{index}");
            let permit = controller.try_acquire(&source);
            if let Ok(permit) = permit {
                accepted.fetch_add(1, Ordering::SeqCst);
                // Keep every successful reservation alive until all workers
                // have attempted acquisition, making the capacity assertion
                // independent of thread completion order.
                barrier.wait();
                drop(permit);
            } else {
                barrier.wait();
            }
        }));
    }

    barrier.wait();
    for thread in threads {
        thread.join().expect("worker thread");
    }

    assert_eq!(accepted.load(Ordering::SeqCst), CAPACITY);
    assert_eq!(controller.active_count(), Ok(0));
}

#[test]
fn dropping_permits_from_cloned_controllers_releases_global_capacity() {
    let mut limits = config();
    limits.max_in_flight = 1;
    let controller = AdmissionController::new(limits).expect("valid config");
    let clone = controller.clone();

    let permit = clone.try_acquire("shared-source").expect("permit");
    assert_eq!(
        controller.try_acquire("other-source").err(),
        Some(AdmissionError::AtCapacity)
    );

    drop(permit);
    let next = controller
        .try_acquire("other-source")
        .expect("capacity released across clones");
    assert_eq!(clone.active_count(), Ok(1));
    drop(next);
    assert_eq!(controller.active_count(), Ok(0));
}
