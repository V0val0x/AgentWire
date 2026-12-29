#[cfg(unix)]
mod unix_tests {
    use std::io::{BufRead, BufReader};
    use std::time::Duration;

    use agentwire_supervisor::{
        DefaultProcessSupervisor, ProcessSpec, ProcessSupervisor, StdioMode,
    };
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    #[test]
    fn terminates_entire_process_group_without_orphans() {
        let supervisor = DefaultProcessSupervisor::new();
        let mut spec = ProcessSpec::new(
            "sh",
            vec!["-c".to_string(), "sleep 30 & echo $!; wait".to_string()],
        );
        spec.stdio = StdioMode::Piped;

        let id = supervisor.spawn_isolated(&spec).expect("spawn isolated");
        let stdout = supervisor
            .take_stdout(id)
            .expect("take stdout")
            .expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read grandchild pid");
        let grandchild_pid: i32 = line.trim().parse().expect("valid grandchild pid");
        let grandchild = Pid::from_raw(grandchild_pid);

        assert!(
            kill(grandchild, None).is_ok(),
            "grandchild should be alive before termination"
        );

        let _outcome = supervisor
            .terminate_group(id, Duration::from_millis(400))
            .expect("terminate group");

        // Give the kernel a brief moment to reap the signaled grandchild.
        let mut dead = false;
        for _ in 0..20 {
            if matches!(kill(grandchild, None), Err(Errno::ESRCH)) {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(dead, "grandchild process {grandchild_pid} leaked as orphan");
        assert!(supervisor.list_active().is_empty());
    }
}

#[cfg(windows)]
mod windows_tests {
    use std::time::Duration;

    use agentwire_supervisor::{
        DefaultProcessSupervisor, ProcessSpec, ProcessSupervisor, StdioMode,
    };

    #[test]
    fn terminates_windows_job_object_cleanly() {
        let supervisor = DefaultProcessSupervisor::new();
        let mut spec = ProcessSpec::new(
            "cmd",
            vec!["/C".to_string(), "timeout /T 5 /NOBREAK > NUL".to_string()],
        );
        spec.stdio = StdioMode::Null;

        let id = supervisor.spawn_isolated(&spec).expect("spawn isolated");
        let _outcome = supervisor
            .terminate_group(id, Duration::from_millis(300))
            .expect("terminate job");
        assert!(supervisor.list_active().is_empty());
    }
}
