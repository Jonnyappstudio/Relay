use std::collections::VecDeque;
use std::io::{self, ErrorKind, Write};

// Each allocation stays untouched until its write completes, including EAGAIN retries.
#[derive(Default)]
pub struct InputQueue {
    chunks: VecDeque<Vec<u8>>,
    offset: usize,
    pub bytes: usize,
}
impl InputQueue {
    pub fn push(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.bytes += data.len();
            self.chunks.push_back(data);
        }
    }
    pub fn write(&mut self, writer: &mut impl Write, serial: bool) -> io::Result<()> {
        let Some(chunk) = self.chunks.front() else {
            return Ok(());
        };
        match writer.write(&chunk[self.offset..]) {
            Ok(n) => {
                self.offset += n;
                self.bytes -= n;
                if self.offset == chunk.len() {
                    self.chunks.pop_front();
                    self.offset = 0;
                }
                Ok(())
            }
            Err(e)
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                    || (serial && e.kind() == ErrorKind::TimedOut) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct SlowWriter {
        attempts: usize,
        pointer: usize,
        output: Vec<u8>,
    }
    impl Write for SlowWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.attempts += 1;
            if self.attempts == 1 {
                self.pointer = data.as_ptr() as usize;
                return Err(ErrorKind::WouldBlock.into());
            }
            if self.attempts == 2 {
                assert_eq!(data.as_ptr() as usize, self.pointer);
                assert_eq!(data, b"\x1b[D");
            }
            let n = data.len().min(2);
            self.output.extend_from_slice(&data[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("Must never flush incoming SSH data")
        }
    }
    #[test]
    fn held_keys_preserve_retry_buffer_and_partial_write_order() {
        let mut queue = InputQueue::default();
        let mut writer = SlowWriter {
            attempts: 0,
            pointer: 0,
            output: vec![],
        };
        queue.push(b"\x1b[D".to_vec());
        queue.write(&mut writer, false).unwrap();
        for _ in 0..1000 {
            queue.push(b"\x1b[D".to_vec());
        }
        while queue.bytes > 0 {
            queue.write(&mut writer, false).unwrap();
        }
        assert_eq!(writer.output, b"\x1b[D".repeat(1001));
    }
    #[test]
    fn serial_timeout_preserves_unsent_input_but_real_errors_surface() {
        struct Failing(ErrorKind);
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut queue = InputQueue::default();
        queue.push(b"abc".to_vec());
        queue
            .write(&mut Failing(ErrorKind::TimedOut), true)
            .unwrap();
        assert_eq!(queue.bytes, 3);
        assert!(queue
            .write(&mut Failing(ErrorKind::BrokenPipe), true)
            .is_err());
        let mut output = vec![];
        queue.write(&mut output, true).unwrap();
        assert_eq!(output, b"abc");
    }
}
