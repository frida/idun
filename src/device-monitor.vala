using Efni;

namespace Idun {
	public sealed class DeviceMonitor : Object {
		public signal void device_attached (Device device);
		public signal void device_detached (Device device);

		private signal void state_changed ();

		public delegate bool Predicate (Device device);

#if HAVE_DAEMON
		private bool use_daemon = true;
		private DaemonLocator? locate_daemon;
#endif

		private State state = CREATED;
		private Gee.List<Backend> backends = new Gee.ArrayList<Backend> ();
		private Gee.Map<string, Device> devices = new Gee.HashMap<string, Device> ();

		private enum State {
			CREATED,
			STARTING,
			STARTED,
			STOPPED,
		}

		private delegate void NotifyCompleteFunc ();

#if HAVE_DAEMON
		internal DeviceMonitor.for_daemon () {
			use_daemon = false;
		}

		public void set_daemon_locator (owned DaemonLocator locator) {
			locate_daemon = (owned) locator;
		}
#endif

		public async void start (Cancellable? cancellable = null) throws Efni.Error, IOError {
			state = STARTING;

			Efni.Error? api_error = null;
			IOError? io_error = null;
			try {
				yield perform_start (cancellable);
			} catch (Efni.Error e) {
				api_error = e;
			} catch (IOError e) {
				io_error = e;
			}

			if (state == STARTING)
				state = CREATED;
			state_changed ();

			if (api_error != null)
				throw api_error;
			if (io_error != null)
				throw io_error;
		}

		private async void perform_start (Cancellable? cancellable) throws Efni.Error, IOError {
			yield add_backends (cancellable);
			if (state == STOPPED)
				return;

			var remaining = backends.size + 1;

			NotifyCompleteFunc on_complete = () => {
				remaining--;
				if (remaining == 0)
					perform_start.callback ();
			};

			foreach (var backend in backends)
				do_start.begin (backend, cancellable, on_complete);

			var source = new IdleSource ();
			source.set_callback (() => {
				on_complete ();
				return Source.REMOVE;
			});
			source.attach (MainContext.get_thread_default ());

			yield;

			on_complete = null;

#if !MACOS
			var b = (PortableCoreDeviceBackend) backends.first_match (b => b is PortableCoreDeviceBackend);
			if (b != null && b.supports_modeswitch)
				yield b.activate_modeswitch_support (cancellable);
#endif

			state = STARTED;

			foreach (var device in devices.values.to_array ())
				device_attached (device);
		}

		/**
		 * Lists the devices currently attached, starting the monitor first if needed.
		 */
		public async Gee.List<Device> enumerate_devices (Cancellable? cancellable = null) throws Efni.Error, IOError {
			yield ensure_started (cancellable);

			return new Gee.ArrayList<Device>.wrap (devices.values.to_array ());
		}

		/**
		 * Gets the device with the given UDID.
		 *
		 * @param udid the device identifier
		 * @param timeout milliseconds to wait for a match, 0 to not wait, or -1 to wait indefinitely
		 */
		public async Device get_device_by_udid (string udid, int timeout = 0, Cancellable? cancellable = null)
				throws Efni.Error, IOError {
			return check_device (yield find_device_by_udid (udid, timeout, cancellable));
		}

		/**
		 * Gets the first device accepted by @predicate.
		 *
		 * @param predicate function deciding whether a device matches
		 * @param timeout milliseconds to wait for a match, 0 to not wait, or -1 to wait indefinitely
		 */
		public async Device get_device (Predicate predicate, int timeout = 0, Cancellable? cancellable = null)
				throws Efni.Error, IOError {
			return check_device (yield find_device (predicate, timeout, cancellable));
		}

		private static Device check_device (Device? device) throws Efni.Error {
			if (device == null)
				throw new Efni.Error.INVALID_ARGUMENT ("Device not found");
			return device;
		}

		/**
		 * Finds the device with the given UDID.
		 *
		 * @param udid the device identifier
		 * @param timeout milliseconds to wait for a match, 0 to not wait, or -1 to wait indefinitely
		 * @return the device, or null if not found
		 */
		public async Device? find_device_by_udid (string udid, int timeout = 0, Cancellable? cancellable = null)
				throws Efni.Error, IOError {
			return yield find_device (device => device.udid == udid, timeout, cancellable);
		}

		/**
		 * Finds the first device accepted by @predicate.
		 *
		 * @param predicate function deciding whether a device matches
		 * @param timeout milliseconds to wait for a match, 0 to not wait, or -1 to wait indefinitely
		 * @return the device, or null if not found
		 */
		public async Device? find_device (Predicate predicate, int timeout = 0, Cancellable? cancellable = null)
				throws Efni.Error, IOError {
			yield ensure_started (cancellable);

			foreach (var device in devices.values) {
				if (predicate (device))
					return device;
			}

			if (timeout == 0)
				return null;

			bool waiting = true;
			Device? found = null;

			ulong attached_handler = device_attached.connect (device => {
				if (!waiting || !predicate (device))
					return;
				found = device;
				waiting = false;
				find_device.callback ();
			});

			ulong state_handler = state_changed.connect (() => {
				if (!waiting || state == STARTED)
					return;
				waiting = false;
				find_device.callback ();
			});

			Source? timeout_source = null;
			if (timeout > 0) {
				timeout_source = new TimeoutSource (timeout);
				timeout_source.set_callback (() => {
					if (!waiting)
						return Source.REMOVE;
					waiting = false;
					find_device.callback ();
					return Source.REMOVE;
				});
				timeout_source.attach (MainContext.get_thread_default ());
			}

			var cancel_source = new CancellableSource (cancellable);
			cancel_source.set_callback (() => {
				if (!waiting)
					return Source.REMOVE;
				waiting = false;
				find_device.callback ();
				return Source.REMOVE;
			});
			cancel_source.attach (MainContext.get_thread_default ());

			yield;

			cancel_source.destroy ();
			if (timeout_source != null)
				timeout_source.destroy ();
			disconnect (state_handler);
			disconnect (attached_handler);

			if (found == null && cancellable != null)
				cancellable.set_error_if_cancelled ();

			return found;
		}

		private async void ensure_started (Cancellable? cancellable) throws Efni.Error, IOError {
			switch (state) {
				case CREATED:
					yield start (cancellable);
					break;
				case STARTING: {
					bool waiting = true;

					ulong handler = state_changed.connect (() => {
						if (!waiting)
							return;
						waiting = false;
						ensure_started.callback ();
					});

					var cancel_source = new CancellableSource (cancellable);
					cancel_source.set_callback (() => {
						if (!waiting)
							return Source.REMOVE;
						waiting = false;
						ensure_started.callback ();
						return Source.REMOVE;
					});
					cancel_source.attach (MainContext.get_thread_default ());

					yield;

					cancel_source.destroy ();
					disconnect (handler);

					if (cancellable != null)
						cancellable.set_error_if_cancelled ();
					if (state != STARTED)
						throw new Efni.Error.INVALID_OPERATION ("Device monitor failed to start");
					break;
				}
				case STARTED:
					break;
				case STOPPED:
					throw new Efni.Error.INVALID_OPERATION ("Device monitor has been stopped");
			}
		}

		private async void add_backends (Cancellable? cancellable) throws Efni.Error, IOError {
#if HAVE_DAEMON
			if (use_daemon) {
				var client = yield DaemonClient.open_shared (locate_daemon, cancellable);
				if (state == STOPPED) {
					yield client.close (cancellable);
					return;
				}
#if MACOS
				add_backend (new UsbmuxBackend ());
#else
				add_backend (new UsbmuxBackend (null));
#endif
				add_backend (new DaemonCoreDeviceBackend (client));
				return;
			}
#endif
#if MACOS
			add_backend (new UsbmuxBackend ());
			add_backend (new MacOSCoreDeviceBackend ());
#else
			var pairing_store = new PairingStore ();
			add_backend (new UsbmuxBackend (pairing_store));
			add_backend (new PortableCoreDeviceBackend (pairing_store));
#endif
		}

		public async void stop (Cancellable? cancellable = null) throws IOError {
			state = STOPPED;

			var remaining = backends.size + 1;

			NotifyCompleteFunc on_complete = () => {
				remaining--;
				if (remaining == 0)
					stop.callback ();
			};

			foreach (var backend in backends)
				do_stop.begin (backend, cancellable, on_complete);

			var source = new IdleSource ();
			source.set_callback (() => {
				on_complete ();
				return Source.REMOVE;
			});
			source.attach (MainContext.get_thread_default ());

			yield;

			on_complete = null;

			foreach (var device in devices.values)
				device.close ();
			devices.clear ();

			backends.clear ();

			state_changed ();
		}

		private async void do_start (Backend backend, Cancellable? cancellable, NotifyCompleteFunc on_complete) {
			try {
				yield backend.start (cancellable);
			} catch (IOError e) {
			}

			on_complete ();
		}

		private async void do_stop (Backend backend, Cancellable? cancellable, NotifyCompleteFunc on_complete) {
			try {
				yield backend.stop (cancellable);
			} catch (IOError e) {
			}

			on_complete ();
		}

		private void add_backend (Backend backend) {
			backends.add (backend);
			backend.transport_attached.connect (on_transport_attached);
			backend.transport_detached.connect (on_transport_detached);
		}

		private void on_transport_attached (Transport transport) {
			unowned string udid = transport.udid;

			var device = devices[udid];
			if (device == null) {
				device = new Device (udid);
				devices[udid] = device;
			}

			device.transports.add (transport);

			if (state != STARTING && device.transports.size == 1)
				device_attached (device);
		}

		private void on_transport_detached (Transport transport) {
			unowned string udid = transport.udid;

			var device = devices[udid];
			device.transports.remove (transport);
			if (device.transports.is_empty) {
				devices.unset (udid);

				if (state != STARTING)
					device_detached (device);
			}
		}
	}

	public sealed class Device : Object, ChannelProvider {
		public ConnectionType connection_type {
			get {
				return (transports.first_match (t => t.connection_type == USB) != null)
					? ConnectionType.USB
					: ConnectionType.NETWORK;
			}
		}

		public string udid {
			get;
			construct;
		}

		internal Device (string udid) {
			Object (udid: udid);
		}

		public string name {
			get {
				var transport = transports.first_match (t => t.name != null);
				if (transport == null)
					return "iOS Device";
				return transport.name;
			}
		}

		public Variant? icon {
			get {
				var transport = transports.first_match (t => t.icon != null);
				if (transport == null)
					return null;
				return transport.icon;
			}
		}

		public Gee.Set<Transport> transports {
			get;
			default = new Gee.TreeSet<Transport> (compare_transports);
		}

		private const int64 MIN_TUNNEL_AGE_FOR_REPLACEMENT = 5 * TimeSpan.SECOND;

		private const string[] LOCKDOWN_SERVICES_WITHOUT_ESCROW_BAG_SUPPORT = {
			"com.apple.accessibility.axAuditDaemon.remoteserver",
			"com.apple.afc",
			"com.apple.companion_proxy",
			"com.apple.crashreportcopymobile",
			"com.apple.GPUTools.MobileService",
			"com.apple.idamd",
			"com.apple.PurpleReverseProxy.Conn",
			"com.apple.streaming_zip_conduit",
			"com.apple.webinspector",
		};

		internal void close () {
			transports.clear ();
		}

		public UsbmuxDevice? find_usbmux_device () {
			var t = transports.first_match (t => t.usbmux_device != null);
			return (t != null) ? t.usbmux_device : null;
		}

		private UsbmuxTransport get_usbmux_transport () throws Efni.Error {
			var t = transports.first_match (t => t is UsbmuxTransport);
			if (t == null)
				throw new Efni.Error.NOT_SUPPORTED ("USB connection not available");
			return (UsbmuxTransport) t;
		}

		public async Tunnel? find_tunnel (Cancellable? cancellable) throws Efni.Error, IOError {
			var usbmux_device = find_usbmux_device ();

			var transports_to_try = new Gee.ArrayList<Transport> ();
			transports_to_try.add_all_iterator (transports.filter (t => t.usbmux_device == null));
			transports_to_try.add_all_iterator (transports.filter (t => t.usbmux_device != null));

			foreach (var transport in transports_to_try) {
				Tunnel? tunnel = yield transport.find_tunnel (usbmux_device, cancellable);
				if (tunnel != null)
					return tunnel;
			}

			return null;
		}

		/**
		 * Resolves a service through the device's tunnel.
		 *
		 * iOS 17 snapshots the services when a tunnel opens and keeps serving that snapshot, so services
		 * published later, such as those from a Developer Disk Image mounted afterwards, only show up on a
		 * new tunnel. When the service is missing there, the tunnel is replaced and the lookup retried, unless
		 * the tunnel is too recent to have missed anything.
		 */
		public async ServiceInfo resolve_tunnel_service (string[] identifiers, Cancellable? cancellable, out Tunnel tunnel)
				throws Efni.Error, IOError {
			Tunnel? current = yield find_tunnel (cancellable);
			if (current == null)
				throw new Efni.Error.NOT_SUPPORTED ("Tunnel not available");

			try {
				var service = yield current.resolve_service (identifiers, cancellable);
				tunnel = current;
				return service;
			} catch (Efni.Error e) {
				if (!(e is Efni.Error.NOT_SUPPORTED) || !snapshot_may_be_stale (current))
					throw e;
			}

			yield discard_tunnel (current, cancellable);

			current = yield find_tunnel (cancellable);
			if (current == null)
				throw new Efni.Error.NOT_SUPPORTED ("Tunnel not available");

			var service = yield current.resolve_service (identifiers, cancellable);
			tunnel = current;
			return service;
		}

		private bool snapshot_may_be_stale (Tunnel tunnel) {
			if (get_monotonic_time () - tunnel.opened_at < MIN_TUNNEL_AGE_FOR_REPLACEMENT)
				return false;

			string? version = tunnel.directory.query_os_version ();
			return version != null && version.split (".")[0] == "17";
		}

		/**
		 * Closes a tunnel previously returned by find_tunnel(), so that the next call opens a new one.
		 */
		public async void discard_tunnel (Tunnel tunnel, Cancellable? cancellable) throws IOError {
			foreach (var transport in transports.to_array ())
				yield transport.discard_tunnel (tunnel, cancellable);
		}

		public async LockdownClient get_lockdown_client (Cancellable? cancellable) throws Efni.Error, IOError {
			var stream = yield open_lockdown_service ("", cancellable);
			return new LockdownClient (stream);
		}

		public async IOStream open_lockdown_service (string name_with_options, Cancellable? cancellable) throws Efni.Error, IOError {
			var tokens = name_with_options.split ("?", 2);
			unowned string service_name = (tokens.length > 0) ? tokens[0] : "";
			bool force_usbmux = false;
			if (tokens.length > 1) {
				unowned string options = tokens[1];
				force_usbmux = "force_transport=usbmux" in options;
			}

			Tunnel? tunnel = null;
			if (!force_usbmux)
				tunnel = yield find_tunnel (cancellable);
			if (tunnel != null) {
				string[] candidates = (service_name == "")
					? new string[] { "com.apple.mobile.lockdown.remote.trusted" }
					: new string[] { service_name, service_name + ".shim.remote" };
				var service_info = yield resolve_tunnel_service (candidates, cancellable, out tunnel);
				bool needs_checkin = service_info.name != service_name;

				var stream = yield tunnel.open_tcp_connection (service_info.port, cancellable);

				if (needs_checkin) {
					var service = new PlistServiceClient (stream);

					var checkin = new Plist ();
					checkin.set_string ("Request", "RSDCheckin");
					checkin.set_string ("Label", "Xcode");
					checkin.set_string ("ProtocolVersion", "2");
					unowned Bytes? key = tunnel.remote_unlock_host_key;
					if (key != null && lockdown_service_supports_escrow_bag (service_name))
						checkin.set_bytes ("EscrowBag", key);

					try {
						yield service.query (checkin, cancellable);

						var result = yield service.read_message (cancellable);
						if (result.has ("Error")) {
							var error_type = result.get_string ("Error");
							if (error_type == "ServiceProhibited")
								throw new Efni.Error.PERMISSION_DENIED ("Service prohibited");
							throw new Efni.Error.NOT_SUPPORTED ("%s", error_type);
						}
					} catch (PlistServiceError e) {
						throw new Efni.Error.PROTOCOL ("%s", e.message);
					} catch (PlistError e) {
						throw new Efni.Error.PROTOCOL ("%s", e.message);
					}
				}

				return stream;
			}

			return yield get_usbmux_transport ().open_lockdown_service (name_with_options, cancellable);
		}

		// FIXME: Replace with `element in array`-check once Vala compiler bug has been fixed so generated C code is warning-free.
		private static bool lockdown_service_supports_escrow_bag (string name) {
			foreach (unowned string s in LOCKDOWN_SERVICES_WITHOUT_ESCROW_BAG_SUPPORT) {
				if (s == name)
					return false;
			}
			return true;
		}

		public async IOStream open_channel (string address, Cancellable? cancellable) throws Efni.Error, IOError {
			string[] tokens = address.split (":", 2);
			unowned string protocol = tokens[0];
			unowned string location = tokens[1];

			if (protocol == "tcp") {
				var channel = yield open_tcp_channel (location, ALLOW_ANY_TRANSPORT, cancellable);
				return channel.stream;
			}

			if (protocol == "lockdown")
				return yield open_lockdown_service (location, cancellable);

			throw new Efni.Error.NOT_SUPPORTED ("Unsupported channel address");
		}

		public async TcpChannel open_tcp_channel (string location, OpenTcpChannelFlags flags, Cancellable? cancellable)
				throws Efni.Error, IOError {
			var usbmux_device = find_usbmux_device ();
			var tunnel = yield find_tunnel (cancellable);

			uint16 port;
			ulong raw_port;
			if (ulong.try_parse (location, out raw_port)) {
				if (raw_port == 0 || raw_port > uint16.MAX)
					throw new Efni.Error.INVALID_ARGUMENT ("Invalid TCP port");
				port = (uint16) raw_port;
			} else {
				if (tunnel == null)
					throw new Efni.Error.NOT_SUPPORTED ("Unable to resolve port name; tunnel not available");
				if ((flags & OpenTcpChannelFlags.ALLOW_TUNNEL) == 0)
					throw new Efni.Error.NOT_SUPPORTED ("Connection to tunnel service not allowed by flags");
				var service_info = yield resolve_tunnel_service (new string[] { location }, cancellable, out tunnel);
				port = service_info.port;
			}

			Efni.Error? pending_error = null;

			if ((flags & OpenTcpChannelFlags.ALLOW_TUNNEL) != 0 && tunnel != null) {
				try {
					var stream = yield tunnel.open_tcp_connection (port, cancellable);
					return new TcpChannel () { stream = stream, kind = TUNNEL };
				} catch (Efni.Error e) {
					if (e is Efni.Error.SERVER_NOT_RUNNING || e is Efni.Error.TRANSPORT || e is Efni.Error.TIMED_OUT)
						pending_error = e;
					else
						throw e;
				}
			}

			if ((flags & OpenTcpChannelFlags.ALLOW_USBMUX) != 0 && usbmux_device != null) {
				if (usbmux_device.connection_type == USB) {
					UsbmuxClient client = null;
					try {
						client = yield UsbmuxClient.open (cancellable);

						yield client.connect_to_port (usbmux_device.id, port, cancellable);

						return new TcpChannel () { stream = client.connection, kind = USBMUX };
					} catch (GLib.Error e) {
						if (client != null)
							client.close.begin ();

						if (e is UsbmuxError.CONNECTION_REFUSED)
							throw new Efni.Error.SERVER_NOT_RUNNING ("%s", e.message);

						throw new Efni.Error.TRANSPORT ("%s", e.message);
					}
				}

				InetSocketAddress device_address = usbmux_device.network_address;
				var target_address = (InetSocketAddress) Object.new (typeof (InetSocketAddress),
					address: device_address.address,
					port: port,
					flowinfo: device_address.flowinfo,
					scope_id: device_address.scope_id
				);

				var client = new SocketClient ();
				try {
					var connection = yield client.connect_async (target_address, cancellable);

					Tcp.enable_nodelay (connection.socket);

					return new TcpChannel () { stream = connection, kind = USBMUX };
				} catch (GLib.Error e) {
					if (e is IOError.CONNECTION_REFUSED)
						throw new Efni.Error.SERVER_NOT_RUNNING ("%s", e.message);

					throw new Efni.Error.TRANSPORT ("%s", e.message);
				}
			}

			if (pending_error != null)
				throw pending_error;
			throw new Efni.Error.TRANSPORT ("No viable transport found");
		}

		private static int compare_transports (Transport a, Transport b) {
			int res = score_transport (b) - score_transport (a);
			if (res != 0)
				return res;

			if (a == b)
				return 0;

			uintptr ap = (uintptr) (void *) a;
			uintptr bp = (uintptr) (void *) b;

			return (ap < bp) ? -1 : 1;
		}

		private static int score_transport (Transport t) {
			int score = 0;
			if (t.connection_type == USB)
				score++;
			if (t.usbmux_device != null)
				score++;
			return score;
		}
	}

	public class TcpChannel {
		public IOStream stream;
		public Kind kind;

		public enum Kind {
			USBMUX,
			TUNNEL
		}
	}

	[Flags]
	public enum OpenTcpChannelFlags {
		ALLOW_USBMUX,
		ALLOW_TUNNEL,
		ALLOW_ANY_TRANSPORT = ALLOW_USBMUX | ALLOW_TUNNEL,
	}

	public interface Transport : Object {
		public abstract ConnectionType connection_type {
			get;
		}

		public abstract string udid {
			get;
		}

		public abstract string? name {
			get;
		}

		public abstract Variant? icon {
			get;
		}

		public abstract UsbmuxDevice? usbmux_device {
			get;
		}

		public abstract async Tunnel? find_tunnel (UsbmuxDevice? device, Cancellable? cancellable) throws Efni.Error, IOError;
		public abstract async void discard_tunnel (Tunnel tunnel, Cancellable? cancellable) throws IOError;
	}

	public enum ConnectionType {
		USB,
		NETWORK
	}

	public interface Tunnel : Object {
		public abstract ServiceDirectory directory {
			get;
		}

		public abstract int64 opened_at {
			get;
		}

		public abstract Bytes? remote_unlock_host_key {
			get;
		}

		public abstract uint16 rsd_port {
			get;
		}

		public abstract NetworkStack netstack {
			get;
		}

		public abstract async void close (Cancellable? cancellable) throws IOError;
		public abstract async IOStream open_tcp_connection (uint16 port, Cancellable? cancellable) throws Efni.Error, IOError;
		public abstract UdpSocket create_udp_socket () throws Efni.Error;
		public abstract InetSocketAddress make_remote_address (uint16 port);

		public async ServiceInfo resolve_service (string[] identifiers, Cancellable? cancellable) throws Efni.Error, IOError {
			ServiceInfo? service = directory.find_first_service (identifiers);
			if (service != null)
				return service;

			yield refresh_discovery (cancellable);

			service = directory.find_first_service (identifiers);
			if (service == null)
				throw new Efni.Error.NOT_SUPPORTED ("Service '%s' not found", identifiers[0]);
			return service;
		}

		public abstract async void refresh_discovery (Cancellable? cancellable) throws Efni.Error, IOError;
	}

	public interface Backend : Object {
		public signal void transport_attached (Transport transport);
		public signal void transport_detached (Transport transport);

		public abstract async void start (Cancellable? cancellable) throws IOError;
		public abstract async void stop (Cancellable? cancellable) throws IOError;
	}

	private sealed class UsbmuxBackend : Object, Backend {
#if !MACOS
		public PairingStore? pairing_store {
			get;
			construct;
		}
#endif

		public bool available {
			get {
				return usbmux != null;
			}
		}

		private Gee.Map<uint, UsbmuxTransport> transports = new Gee.HashMap<uint, UsbmuxTransport> ();
		private Gee.Set<UsbmuxTransport> announced_transports = new Gee.HashSet<UsbmuxTransport> ();

		private UsbmuxClient? usbmux;

		private Promise<bool> start_request;
		private Cancellable start_cancellable;
		private SourceFunc on_start_completed;

		private Cancellable io_cancellable = new Cancellable ();

#if !MACOS
		public UsbmuxBackend (PairingStore? pairing_store) {
			Object (pairing_store: pairing_store);
		}
#endif

		public async void start (Cancellable? cancellable) throws IOError {
			start_request = new Promise<bool> ();
			start_cancellable = new Cancellable ();
			on_start_completed = start.callback;

			var main_context = MainContext.get_thread_default ();

			var timeout_source = new TimeoutSource (500);
			timeout_source.set_callback (start.callback);
			timeout_source.attach (main_context);

			var cancel_source = new CancellableSource (cancellable);
			cancel_source.set_callback (start.callback);
			cancel_source.attach (main_context);

			do_start.begin ();

			yield;

			cancel_source.destroy ();
			timeout_source.destroy ();
			on_start_completed = null;
		}

		private async void do_start () {
			bool success = yield try_open_usbmux_client ();
			if (success) {
				/* Perform a dummy-request to flush out any pending device attach notifications. */
				try {
					yield usbmux.connect_to_port (uint.MAX, 0, start_cancellable);
					assert_not_reached ();
				} catch (GLib.Error expected_error) {
					if (expected_error.code == IOError.CONNECTION_CLOSED) {
						/* Deal with usbmuxd closing the connection when receiving commands in the wrong state. */
						usbmux.close.begin (null);

						success = yield try_open_usbmux_client ();
						if (success) {
							UsbmuxClient flush_client = null;
							try {
								flush_client = yield UsbmuxClient.open (start_cancellable);
								try {
									yield flush_client.connect_to_port (uint.MAX, 0, start_cancellable);
									assert_not_reached ();
								} catch (GLib.Error expected_error) {
								}
							} catch (GLib.Error e) {
								success = false;
							}

							if (flush_client != null)
								flush_client.close.begin (null);

							if (!success && usbmux != null) {
								usbmux.close.begin (null);
								usbmux = null;
							}
						}
					}
				}
			}

			start_request.resolve (success);

			if (on_start_completed != null)
				on_start_completed ();
		}

		private async bool try_open_usbmux_client () {
			bool success = true;

			try {
				usbmux = yield UsbmuxClient.open (start_cancellable);
				usbmux.device_attached.connect (on_device_attached);
				usbmux.device_detached.connect (on_device_detached);

				yield usbmux.enable_listen_mode (start_cancellable);
			} catch (GLib.Error e) {
				success = false;
			}

			if (!success && usbmux != null) {
				usbmux.close.begin (null);
				usbmux = null;
			}

			return success;
		}

		public async void stop (Cancellable? cancellable) throws IOError {
			io_cancellable.cancel ();
			start_cancellable.cancel ();

			try {
				yield start_request.future.wait_async (cancellable);
			} catch (Efni.Error e) {
				assert_not_reached ();
			}

			if (usbmux != null) {
				yield usbmux.close (cancellable);
				usbmux = null;
			}

			transports.clear ();
			announced_transports.clear ();
		}

		private void on_device_attached (UsbmuxDevice device) {
			if (transports.has_key (device.id))
				return;
			add_transport.begin (device);
		}

		private void on_device_detached (UsbmuxDevice device) {
			remove_transport (device);
		}

		private async void add_transport (UsbmuxDevice device) {
#if MACOS
			var transport = new UsbmuxTransport (device);
#else
			var transport = new UsbmuxTransport (device, pairing_store);
#endif
			transports[device.id] = transport;

			string? name = null;
			Variant? icon = null;
			if (device.connection_type == USB) {
				bool got_details = false;
				for (int i = 1; !got_details && transports[device.id] == transport; i++) {
					try {
						_extract_details_for_device (device.product_id, device.udid, out name, out icon);
						got_details = true;
					} catch (Efni.Error e) {
						if (i != 20) {
							var main_context = MainContext.get_thread_default ();

							var delay_source = new TimeoutSource.seconds (1);
							delay_source.set_callback (add_transport.callback);
							delay_source.attach (main_context);

							var cancel_source = new CancellableSource (io_cancellable);
							cancel_source.set_callback (add_transport.callback);
							cancel_source.attach (main_context);

							yield;

							cancel_source.destroy ();
							delay_source.destroy ();

							if (io_cancellable.is_cancelled ())
								return;
						} else {
							break;
						}
					}
				}
				if (transports[device.id] != transport)
					return;
				if (!got_details) {
					remove_transport (device);
					return;
				}
			} else {
				name = "iOS Device [%s]".printf (device.network_address.address.to_string ());
			}
			transport._name = (owned) name;
			transport._icon = (owned) icon;

			announced_transports.add (transport);
			transport_attached (transport);
		}

		private void remove_transport (UsbmuxDevice device) {
			UsbmuxTransport transport;
			if (!transports.unset (device.id, out transport))
				return;
			if (announced_transports.remove (transport))
				transport_detached (transport);
		}

		public extern static void _extract_details_for_device (int product_id, string udid, out string name,
			out Variant? icon) throws Efni.Error;
	}

	private sealed class UsbmuxTransport : Object, Transport {
		public UsbmuxDevice device {
			get;
			construct;
		}

#if !MACOS
		public PairingStore? pairing_store {
			get;
			construct;
		}
#endif

		public ConnectionType connection_type {
			get {
				return device.connection_type;
			}
		}

		public string udid {
			get {
				return device.udid;
			}
		}

		public string? name {
			get {
				return _name;
			}
		}

		public Variant? icon {
			get {
				return _icon;
			}
		}

		public UsbmuxDevice? usbmux_device {
			get {
				return device;
			}
		}

		internal string _name;
		internal Variant? _icon;

#if !MACOS
		private Promise<Tunnel?>? tunnel_request;
#endif

		private Gee.Queue<UsbmuxLockdownServiceRequest> lockdown_service_requests =
			new Gee.ArrayQueue<UsbmuxLockdownServiceRequest> ();
		private LockdownClient? cached_lockdown_client;

#if MACOS
		public UsbmuxTransport (UsbmuxDevice device) {
			Object (device: device);
		}
#else
		public UsbmuxTransport (UsbmuxDevice device, PairingStore? store) {
			Object (device: device, pairing_store: store);
		}
#endif

		public async Tunnel? find_tunnel (UsbmuxDevice? device, Cancellable? cancellable) throws Efni.Error, IOError {
#if !MACOS
			if (pairing_store == null)
				return null;

			while (tunnel_request != null) {
				try {
					return yield tunnel_request.future.wait_async (cancellable);
				} catch (Efni.Error e) {
					throw e;
				} catch (IOError e) {
					cancellable.set_error_if_cancelled ();
				}
			}
			tunnel_request = new Promise<Tunnel> ();

			try {
				IOStream? stream = null;
				try {
					stream = yield open_lockdown_service ("com.apple.internal.devicecompute.CoreDeviceProxy", cancellable);
				} catch (Efni.Error e) {
					if (!(e is Efni.Error.NOT_SUPPORTED))
						throw e;
				}

				UsbmuxTunnel? tunnel = null;
				if (stream != null) {
					tunnel = new UsbmuxTunnel (stream, pairing_store);
					tunnel.lost.connect (on_tunnel_lost);
					try {
						yield tunnel.open (cancellable);
					} catch (Efni.Error e) {
						if (e is Efni.Error.NOT_SUPPORTED)
							tunnel = null;
						else
							throw e;
					}
				}

				tunnel_request.resolve (tunnel);

				return tunnel;
			} catch (GLib.Error e) {
				tunnel_request.reject (e);
				tunnel_request = null;

				throw_api_error (e);
			}
#else
			return null;
#endif
		}

		public async void discard_tunnel (Tunnel tunnel, Cancellable? cancellable) throws IOError {
#if !MACOS
			if (tunnel_request == null || !tunnel_request.future.ready || tunnel_request.future.value != tunnel)
				return;
			tunnel_request = null;
			yield tunnel.close (cancellable);
#endif
		}

#if !MACOS
		private void on_tunnel_lost (UsbmuxTunnel tunnel) {
			if (tunnel_request != null && tunnel_request.future.ready && tunnel_request.future.value == tunnel)
				tunnel_request = null;
		}
#endif

		public async IOStream open_lockdown_service (string service_name, Cancellable? cancellable) throws Efni.Error, IOError {
			if (service_name == "") {
				var client = yield open_usbmux_lockdown_client (cancellable);
				return client.service.stream;
			}

			var request = new UsbmuxLockdownServiceRequest (service_name, cancellable);
			bool first_request = lockdown_service_requests.is_empty;
			lockdown_service_requests.offer (request);

			if (first_request)
				process_lockdown_service_requests.begin ();

			return yield request.promise.future.wait_async (cancellable);
		}

		private async void process_lockdown_service_requests () {
			UsbmuxLockdownServiceRequest? req;
			bool already_invalidated = false;
			while ((req = lockdown_service_requests.peek ()) != null) {
				try {
					if (cached_lockdown_client == null)
						cached_lockdown_client = yield open_usbmux_lockdown_client (req.cancellable);
					var stream = yield cached_lockdown_client.start_service (req.service_name, req.cancellable);
					req.promise.resolve (stream);
				} catch (GLib.Error e) {
					if (e is LockdownError.CONNECTION_CLOSED && cached_lockdown_client != null &&
							!already_invalidated) {
						cached_lockdown_client = null;
						already_invalidated = true;
						continue;
					}
					req.promise.reject ((e is LockdownError.INVALID_SERVICE)
						? (Efni.Error) new Efni.Error.NOT_SUPPORTED ("%s", e.message)
						: (Efni.Error) new Efni.Error.TRANSPORT ("%s", e.message));
				}

				lockdown_service_requests.poll ();
			}
		}

		private async LockdownClient open_usbmux_lockdown_client (Cancellable? cancellable) throws Efni.Error, IOError {
			try {
				var client = yield LockdownClient.open (device, cancellable);
				yield client.start_session (cancellable);
				return client;
			} catch (LockdownError e) {
				throw new Efni.Error.NOT_SUPPORTED ("%s", e.message);
			}
		}

		private class UsbmuxLockdownServiceRequest {
			public string service_name;
			public Cancellable? cancellable;
			public Promise<IOStream> promise = new Promise<IOStream> ();

			public UsbmuxLockdownServiceRequest (string service_name, Cancellable? cancellable) {
				this.service_name = service_name;
				this.cancellable = cancellable;
			}
		}
	}

	public interface FruitFinder : Object {
		public static FruitFinder make_default () {
#if LINUX && !ANDROID
			return new LinuxFruitFinder ();
#else
			return new NullFruitFinder ();
#endif
		}

		public abstract string? udid_from_iface (string ifname) throws Efni.Error;
	}

	public sealed class NullFruitFinder : Object, FruitFinder {
		public string? udid_from_iface (string ifname) throws Efni.Error {
			return null;
		}
	}

	public interface PairingBrowser : Object {
		public const string SERVICE_NAME = "_remotepairing._tcp.local";

		public signal void service_discovered (PairingServiceDetails service);

		public static PairingBrowser make_default () {
#if WINDOWS
			return new WindowsPairingBrowser ();
#elif LINUX && !ANDROID
			return new LinuxPairingBrowser ();
#else
			return new NullPairingBrowser ();
#endif
		}

		public abstract async void start (Cancellable? cancellable) throws IOError;
		public abstract async void stop (Cancellable? cancellable) throws IOError;
	}

	public sealed class NullPairingBrowser : Object, PairingBrowser {
		public async void start (Cancellable? cancellable) throws IOError {
		}

		public async void stop (Cancellable? cancellable) throws IOError {
		}
	}

	public class PairingServiceDetails {
		public string identifier;
		public Bytes auth_tag;
		public InetSocketAddress endpoint;
		public InetSocketAddress interface_address;
	}

}
