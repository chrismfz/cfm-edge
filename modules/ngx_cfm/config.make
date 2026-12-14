ngx_addon_name=ngx_cfm
ngx_cargo_manifest=$ngx_addon_dir/Cargo.toml

ngx_rust_make_modules

# bindgen (nginx-sys) reads nginx's headers, and they include OpenSSL's, which
# nginx's own make builds first with --with-openssl. auto/rust makes the crate
# depend on a phony target only, so under make -j cargo raced that build
# ("openssl/ssl.h: No such file"). Wait for what every C object waits for.
cat << END                                                    >> $NGX_MAKEFILE

$ngx_rust_obj: \$(CORE_DEPS) \$(HTTP_DEPS)

END
