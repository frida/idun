namespace Idun.XpcConnectionTest {
	public void add_tests () {
		GLib.Test.add_func ("/XpcConnection/message-spanning-several-data-frames", () => {
			var h = new Harness ((h) => message_spanning_several_data_frames.begin (h as Harness));
			h.run ();
		});
	}

	private async void message_spanning_several_data_frames (Harness h) {
		FakePeer? peer = null;
		try {
			peer = yield FakePeer.open ();

			var connection = new XpcConnection (peer.client_stream);
			connection.activate ();

			var body = new Bytes (new uint8[100 * 1024]);
			yield connection.post (body);

			size_t expected = make_handshake_size () + new XpcMessageBuilder (MSG)
				.add_id (1)
				.add_body (body)
				.build ()
				.get_size ();
			yield peer.wait_for_root_stream_bytes (expected);

			assert_true (peer.root_stream_data_frames > 1);

			connection.cancel ();
		} catch (GLib.Error e) {
			printerr ("\nFAIL: %s\n", e.message);
			assert_not_reached ();
		} finally {
			if (peer != null)
				peer.stop ();
		}

		h.done ();
	}

	private size_t make_handshake_size () {
		Bytes header = new XpcMessageBuilder (HEADER)
			.add_body (new XpcBodyBuilder ()
				.begin_dictionary ()
				.end_dictionary ()
				.build ()
			)
			.build ();
		Bytes ping = new XpcMessageBuilder (PING)
			.build ();
		return header.get_size () + ping.get_size ();
	}

	private class FakePeer : Object {
		public IOStream client_stream {
			get;
			private set;
		}

		public uint root_stream_data_frames {
			get;
			private set;
			default = 0;
		}

		private SocketService service;
		private OutputStream? output;
		private size_t root_stream_bytes = 0;
		private size_t wanted_root_stream_bytes = 0;
		private SourceFunc? on_wanted_bytes;
		private Cancellable cancellable = new Cancellable ();

		private const size_t CLIENT_PREFACE_SIZE = 24;
		private const size_t FRAME_HEADER_SIZE = 9;
		private const uint8 FRAME_DATA = 0x0;
		private const uint8 FRAME_SETTINGS = 0x4;
		private const uint8 FRAME_WINDOW_UPDATE = 0x8;
		private const uint8 FLAG_ACK = 0x1;
		private const uint32 ROOT_STREAM_ID = 1;

		public static async FakePeer open () throws GLib.Error {
			var peer = new FakePeer ();
			yield peer.init ();
			return peer;
		}

		private async void init () throws GLib.Error {
			service = new SocketService ();
			uint16 port = service.add_any_inet_port (null);
			service.incoming.connect ((connection) => {
				serve.begin (connection);
				return true;
			});
			service.start ();

			client_stream = yield new SocketClient ().connect_to_host_async ("127.0.0.1", port, cancellable);
		}

		public void stop () {
			cancellable.cancel ();
			service.stop ();
		}

		public async void wait_for_root_stream_bytes (size_t n) {
			if (root_stream_bytes >= n)
				return;
			wanted_root_stream_bytes = n;
			on_wanted_bytes = wait_for_root_stream_bytes.callback;
			yield;
		}

		private async void serve (SocketConnection connection) {
			var input = connection.get_input_stream ();
			output = connection.get_output_stream ();
			try {
				yield read_exactly (input, CLIENT_PREFACE_SIZE);
				yield write_frame (FRAME_SETTINGS, 0, 0, {});

				while (true) {
					var header = yield read_exactly (input, FRAME_HEADER_SIZE);
					size_t length = (header[0] << 16) | (header[1] << 8) | header[2];
					uint8 type = header[3];
					uint8 flags = header[4];
					uint32 stream_id = ((header[5] & 0x7f) << 24) | (header[6] << 16) | (header[7] << 8) | header[8];
					yield read_exactly (input, length);

					if (type == FRAME_SETTINGS && (flags & FLAG_ACK) == 0)
						yield write_frame (FRAME_SETTINGS, FLAG_ACK, 0, {});
					else if (type == FRAME_DATA && length != 0)
						yield on_data_frame (stream_id, length);
				}
			} catch (GLib.Error e) {
			}
		}

		private async void on_data_frame (uint32 stream_id, size_t length) throws GLib.Error {
			yield write_window_update (0, length);
			yield write_window_update (stream_id, length);

			if (stream_id != ROOT_STREAM_ID)
				return;
			root_stream_data_frames++;
			root_stream_bytes += length;
			if (on_wanted_bytes != null && root_stream_bytes >= wanted_root_stream_bytes) {
				var callback = (owned) on_wanted_bytes;
				on_wanted_bytes = null;
				callback ();
			}
		}

		private async void write_window_update (uint32 stream_id, size_t increment) throws GLib.Error {
			yield write_frame (FRAME_WINDOW_UPDATE, 0, stream_id, {
				(uint8) (increment >> 24),
				(uint8) (increment >> 16),
				(uint8) (increment >> 8),
				(uint8) increment,
			});
		}

		private async void write_frame (uint8 type, uint8 flags, uint32 stream_id, uint8[] payload) throws GLib.Error {
			var frame = new ByteArray.sized ((uint) (FRAME_HEADER_SIZE + payload.length));
			frame.append ({
				(uint8) (payload.length >> 16),
				(uint8) (payload.length >> 8),
				(uint8) payload.length,
				type,
				flags,
				(uint8) (stream_id >> 24),
				(uint8) (stream_id >> 16),
				(uint8) (stream_id >> 8),
				(uint8) stream_id,
			});
			frame.append (payload);
			size_t written;
			yield output.write_all_async (frame.data, Priority.DEFAULT, cancellable, out written);
		}

		private async uint8[] read_exactly (InputStream input, size_t n) throws GLib.Error {
			var buf = new uint8[n];
			size_t bytes_read;
			yield input.read_all_async (buf, Priority.DEFAULT, cancellable, out bytes_read);
			if (bytes_read != n)
				throw new IOError.CLOSED ("Connection closed");
			return buf;
		}
	}

	private class Harness : Idun.Test.AsyncHarness {
		public Harness (owned Idun.Test.AsyncHarness.TestSequenceFunc func) {
			base ((owned) func);
		}
	}
}
