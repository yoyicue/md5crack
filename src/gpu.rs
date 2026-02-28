use metal::*;
use std::path::Path;

pub struct GpuCracker {
    device: Device,
    pipeline: ComputePipelineState,
    pipeline_crypt: ComputePipelineState,
    queue: CommandQueue,
}

impl GpuCracker {
    pub fn new(shader_path: &Path) -> Self {
        let device = Device::system_default().expect("No Metal device found");
        let queue = device.new_command_queue();

        let source = std::fs::read_to_string(shader_path)
            .unwrap_or_else(|e| panic!("Failed to read shader at {}: {}", shader_path.display(), e));

        let options = CompileOptions::new();
        let library = device
            .new_library_with_source(&source, &options)
            .expect("Failed to compile Metal shader");

        let function = library
            .get_function("md5_crack", None)
            .expect("Failed to find md5_crack function");

        let pipeline = device
            .new_compute_pipeline_state_with_function(&function)
            .expect("Failed to create compute pipeline");

        let function_crypt = library
            .get_function("md5_crypt_crack", None)
            .expect("Failed to find md5_crypt_crack function");

        let pipeline_crypt = device
            .new_compute_pipeline_state_with_function(&function_crypt)
            .expect("Failed to create crypt compute pipeline");

        GpuCracker {
            device,
            pipeline,
            pipeline_crypt,
            queue,
        }
    }

    /// Try to crack a batch of words against a target MD5 hash.
    /// Returns the matching word if found.
    pub fn crack_batch(&self, words: &[&str], target_hash: &[u8; 16]) -> Option<String> {
        if words.is_empty() {
            return None;
        }

        let num_words = words.len() as u32;

        // Pack words into flat buffer with offset/length arrays
        let mut flat_buf: Vec<u8> = Vec::new();
        let mut offsets: Vec<u32> = Vec::with_capacity(words.len());
        let mut lengths: Vec<u32> = Vec::with_capacity(words.len());

        for word in words {
            offsets.push(flat_buf.len() as u32);
            lengths.push(word.len() as u32);
            flat_buf.extend_from_slice(word.as_bytes());
        }

        // Parse target hash into 4 x u32 (little-endian)
        let target: [u32; 4] = [
            u32::from_le_bytes([target_hash[0], target_hash[1], target_hash[2], target_hash[3]]),
            u32::from_le_bytes([target_hash[4], target_hash[5], target_hash[6], target_hash[7]]),
            u32::from_le_bytes([target_hash[8], target_hash[9], target_hash[10], target_hash[11]]),
            u32::from_le_bytes([
                target_hash[12],
                target_hash[13],
                target_hash[14],
                target_hash[15],
            ]),
        ];

        let opts = MTLResourceOptions::StorageModeShared;

        // Ensure flat_buf is non-empty for buffer creation
        if flat_buf.is_empty() {
            flat_buf.push(0);
        }

        let words_buf = self.device.new_buffer_with_data(
            flat_buf.as_ptr() as *const _,
            flat_buf.len() as u64,
            opts,
        );
        let offsets_buf = self.device.new_buffer_with_data(
            offsets.as_ptr() as *const _,
            (offsets.len() * 4) as u64,
            opts,
        );
        let lengths_buf = self.device.new_buffer_with_data(
            lengths.as_ptr() as *const _,
            (lengths.len() * 4) as u64,
            opts,
        );
        let target_buf = self.device.new_buffer_with_data(
            target.as_ptr() as *const _,
            16,
            opts,
        );

        // Result buffer: single i32, initialized to -1 (not found)
        let result_val: i32 = -1;
        let result_buf = self.device.new_buffer_with_data(
            &result_val as *const i32 as *const _,
            4,
            opts,
        );

        let num_words_buf = self.device.new_buffer_with_data(
            &num_words as *const u32 as *const _,
            4,
            opts,
        );

        let command_buffer = self.queue.new_command_buffer();
        let encoder = command_buffer.new_compute_command_encoder();

        encoder.set_compute_pipeline_state(&self.pipeline);
        encoder.set_buffer(0, Some(&words_buf), 0);
        encoder.set_buffer(1, Some(&offsets_buf), 0);
        encoder.set_buffer(2, Some(&lengths_buf), 0);
        encoder.set_buffer(3, Some(&target_buf), 0);
        encoder.set_buffer(4, Some(&result_buf), 0);
        encoder.set_buffer(5, Some(&num_words_buf), 0);

        let thread_group_size = self.pipeline.thread_execution_width();
        let grid_size = MTLSize::new(num_words as u64, 1, 1);
        let threadgroup_size = MTLSize::new(thread_group_size, 1, 1);

        encoder.dispatch_threads(grid_size, threadgroup_size);
        encoder.end_encoding();

        command_buffer.commit();
        command_buffer.wait_until_completed();

        // Read result
        let result_ptr = result_buf.contents() as *const i32;
        let result_idx = unsafe { *result_ptr };

        if result_idx >= 0 && (result_idx as usize) < words.len() {
            Some(words[result_idx as usize].to_string())
        } else {
            None
        }
    }

    /// Try to crack a batch of words against a target MD5-crypt hash.
    pub fn crack_batch_crypt(&self, words: &[&str], salt: &[u8], target_hash: &[u8; 16]) -> Option<String> {
        if words.is_empty() {
            return None;
        }

        let num_words = words.len() as u32;

        let mut flat_buf: Vec<u8> = Vec::new();
        let mut offsets: Vec<u32> = Vec::with_capacity(words.len());
        let mut lengths: Vec<u32> = Vec::with_capacity(words.len());

        for word in words {
            offsets.push(flat_buf.len() as u32);
            lengths.push(word.len() as u32);
            flat_buf.extend_from_slice(word.as_bytes());
        }

        let target: [u32; 4] = [
            u32::from_le_bytes([target_hash[0], target_hash[1], target_hash[2], target_hash[3]]),
            u32::from_le_bytes([target_hash[4], target_hash[5], target_hash[6], target_hash[7]]),
            u32::from_le_bytes([target_hash[8], target_hash[9], target_hash[10], target_hash[11]]),
            u32::from_le_bytes([target_hash[12], target_hash[13], target_hash[14], target_hash[15]]),
        ];

        let salt_len = salt.len() as u32;

        let opts = MTLResourceOptions::StorageModeShared;

        if flat_buf.is_empty() {
            flat_buf.push(0);
        }

        let mut salt_buf_data = salt.to_vec();
        if salt_buf_data.is_empty() {
            salt_buf_data.push(0);
        }

        let words_buf = self.device.new_buffer_with_data(
            flat_buf.as_ptr() as *const _,
            flat_buf.len() as u64,
            opts,
        );
        let offsets_buf = self.device.new_buffer_with_data(
            offsets.as_ptr() as *const _,
            (offsets.len() * 4) as u64,
            opts,
        );
        let lengths_buf = self.device.new_buffer_with_data(
            lengths.as_ptr() as *const _,
            (lengths.len() * 4) as u64,
            opts,
        );
        let salt_buf = self.device.new_buffer_with_data(
            salt_buf_data.as_ptr() as *const _,
            salt_buf_data.len() as u64,
            opts,
        );
        let salt_len_buf = self.device.new_buffer_with_data(
            &salt_len as *const u32 as *const _,
            4,
            opts,
        );
        let target_buf = self.device.new_buffer_with_data(
            target.as_ptr() as *const _,
            16,
            opts,
        );
        let result_val: i32 = -1;
        let result_buf = self.device.new_buffer_with_data(
            &result_val as *const i32 as *const _,
            4,
            opts,
        );
        let num_words_buf = self.device.new_buffer_with_data(
            &num_words as *const u32 as *const _,
            4,
            opts,
        );

        let command_buffer = self.queue.new_command_buffer();
        let encoder = command_buffer.new_compute_command_encoder();

        encoder.set_compute_pipeline_state(&self.pipeline_crypt);
        encoder.set_buffer(0, Some(&words_buf), 0);
        encoder.set_buffer(1, Some(&offsets_buf), 0);
        encoder.set_buffer(2, Some(&lengths_buf), 0);
        encoder.set_buffer(3, Some(&salt_buf), 0);
        encoder.set_buffer(4, Some(&salt_len_buf), 0);
        encoder.set_buffer(5, Some(&target_buf), 0);
        encoder.set_buffer(6, Some(&result_buf), 0);
        encoder.set_buffer(7, Some(&num_words_buf), 0);

        let thread_group_size = self.pipeline_crypt.thread_execution_width();
        let grid_size = MTLSize::new(num_words as u64, 1, 1);
        let threadgroup_size = MTLSize::new(thread_group_size, 1, 1);

        encoder.dispatch_threads(grid_size, threadgroup_size);
        encoder.end_encoding();

        command_buffer.commit();
        command_buffer.wait_until_completed();

        let result_ptr = result_buf.contents() as *const i32;
        let result_idx = unsafe { *result_ptr };

        if result_idx >= 0 && (result_idx as usize) < words.len() {
            Some(words[result_idx as usize].to_string())
        } else {
            None
        }
    }
}
