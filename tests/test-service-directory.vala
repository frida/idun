namespace Idun.ServiceDirectoryTest {
	public void add_tests () {
		GLib.Test.add_func ("/ServiceDirectory/service-without-properties", () => {
			var directory = new ServiceDirectory (make_handshake_body ());

			try {
				var lockdown = directory.find_service ("com.apple.mobile.lockdown.remote.trusted");
				assert_nonnull (lockdown);
				assert_true (lockdown.port == 52437);
				assert_true (lockdown.features.is_empty);

				var first = directory.find_first_service ({
					"com.apple.mobile.lockdown.remote.trusted",
					"com.apple.coredevice.appservice",
				});
				assert_true (first.name == "com.apple.mobile.lockdown.remote.trusted");

				var app_service = directory.find_service ("com.apple.coredevice.appservice");
				assert_true (app_service.port == 52440);
				assert_true (app_service.features.size == 1);
				assert_true (app_service.features[0] == "com.apple.coredevice.feature.launchapplication");

				assert_true (directory.query_services ().size == 2);
			} catch (Efni.Error e) {
				printerr ("\nFAIL: %s\n", e.message);
				assert_not_reached ();
			}
		});
	}

	private Variant make_handshake_body () {
		var lockdown = new VariantBuilder (VariantType.VARDICT);
		lockdown.add ("{sv}", "Port", new Variant.string ("52437"));
		lockdown.add ("{sv}", "Entitlement", new Variant.string ("com.apple.mobile.lockdown.remote.trusted"));

		var features = new VariantBuilder (new VariantType ("av"));
		features.add ("v", new Variant.string ("com.apple.coredevice.feature.launchapplication"));
		var app_service_properties = new VariantBuilder (VariantType.VARDICT);
		app_service_properties.add ("{sv}", "Features", features.end ());
		var app_service = new VariantBuilder (VariantType.VARDICT);
		app_service.add ("{sv}", "Port", new Variant.string ("52440"));
		app_service.add ("{sv}", "Entitlement", new Variant.string ("com.apple.private.CoreDevice.canInstallCustomerContent"));
		app_service.add ("{sv}", "Properties", app_service_properties.end ());

		var services = new VariantBuilder (VariantType.VARDICT);
		services.add ("{sv}", "com.apple.mobile.lockdown.remote.trusted", lockdown.end ());
		services.add ("{sv}", "com.apple.coredevice.appservice", app_service.end ());

		var body = new VariantBuilder (VariantType.VARDICT);
		body.add ("{sv}", "MessageType", new Variant.string ("Handshake"));
		body.add ("{sv}", "Services", services.end ());
		return body.end ();
	}
}
