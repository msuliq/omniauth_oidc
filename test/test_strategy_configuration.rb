# frozen_string_literal: true

require "test_helper"

class TestStrategyConfiguration < Minitest::Test
  include OmniAuthTestHelper
  include LogCapture

  def test_required_configuration_validation
    strategy = OmniAuth::Strategies::Oidc.new(app, client_options: {})

    stub_oidc_config_request

    error = assert_raises(OmniauthOidc::MissingConfigurationError) do
      strategy.send(:config)
    end

    assert_match(/identifier/, error.message)
    assert_match(/secret/, error.message)
    assert_match(/config_endpoint/, error.message)
  end

  def test_missing_identifier_validation
    strategy = OmniAuth::Strategies::Oidc.new(app,
                                              client_options: {
                                                secret: "secret",
                                                config_endpoint: "https://example.com/.well-known/openid-configuration"
                                              })

    error = assert_raises(OmniauthOidc::MissingConfigurationError) do
      strategy.send(:config)
    end

    assert_match(/identifier/, error.message)
  end

  def test_missing_secret_validation
    strategy = OmniAuth::Strategies::Oidc.new(app,
                                              client_options: {
                                                identifier: "test_id",
                                                config_endpoint: "https://example.com/.well-known/openid-configuration"
                                              })

    error = assert_raises(OmniauthOidc::MissingConfigurationError) do
      strategy.send(:config)
    end

    assert_match(/secret/, error.message)
  end

  def test_missing_config_endpoint_validation
    strategy = OmniAuth::Strategies::Oidc.new(app,
                                              client_options: {
                                                identifier: "test_id",
                                                secret: "secret"
                                              })

    error = assert_raises(OmniauthOidc::MissingConfigurationError) do
      strategy.send(:config)
    end

    assert_match(/config_endpoint/, error.message)
  end

  def test_config_fetch_success
    stub_oidc_config_request

    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    config = strategy.send(:config)

    assert_equal "https://example.com", config.issuer
    assert_equal "https://example.com/oauth/authorize", config.authorization_endpoint
    assert_equal "https://example.com/oauth/token", config.token_endpoint
  end

  def test_session_key_namespacing
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(name: :custom_provider))

    key = strategy.send(:session_key, "state")
    assert_equal "omniauth.custom_provider.state", key

    nonce_key = strategy.send(:session_key, "nonce")
    assert_equal "omniauth.custom_provider.nonce", nonce_key
  end

  def test_default_scope
    stub_oidc_config_request

    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    scope = strategy.send(:scope)

    assert_equal "openid profile email", scope
  end

  def test_custom_scope
    stub_oidc_config_request

    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(scope: %w[openid custom]))
    scope = strategy.send(:scope)

    assert_equal "openid custom", scope
  end

  def test_uid_field_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert_equal "sub", strategy.options.uid_field
  end

  def test_uid_field_custom_logs_deprecation_and_uid_stays_sub
    log = capture_log do
      strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(uid_field: "email"))
      strategy.instance_variable_set(:@user_info, OmniauthOidc::ResponseObjects::UserInfo.new(
                                                    "sub" => "user123", "email" => "test@example.com"
                                                  ))

      assert_equal "user123", strategy.uid
    end
    assert_match(/uid_field option is deprecated/, log)
  end

  def test_uid_field_default_logs_nothing
    log = capture_log { OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(uid_field: "sub")) }
    refute_match(/uid_field/, log)
  end

  def test_jwks_cache_ttl_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert_equal 3600, strategy.options.jwks_cache_ttl
  end

  def test_jwks_cache_ttl_custom
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(jwks_cache_ttl: 7200))
    assert_equal 7200, strategy.options.jwks_cache_ttl
  end

  def test_pkce_enabled_by_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert strategy.options.pkce
  end

  def test_pkce_can_be_disabled
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(pkce: false))
    refute strategy.options.pkce
  end

  def test_clock_skew_leeway_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert_equal 60, strategy.options.clock_skew_leeway
  end

  def test_discovery_cache_ttl_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert_equal 3600, strategy.options.discovery_cache_ttl
  end

  def test_send_nonce_enabled_by_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert strategy.options.send_nonce
  end

  def test_fetch_user_info_enabled_by_default
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options)
    assert strategy.options.fetch_user_info
  end

  def test_redirect_uri_defaults_to_request_base_url
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(name: :custom_provider))
    strategy.instance_variable_set(:@env, Rack::MockRequest.env_for("https://app.example.com/auth/custom_provider"))

    assert_equal "https://app.example.com/auth/custom_provider/callback", strategy.send(:redirect_uri)
  end

  def test_redirect_uri_can_be_configured
    custom = "https://login.example.org/auth/oidc/callback"
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(redirect_uri: custom))
    strategy.instance_variable_set(:@env, Rack::MockRequest.env_for("https://app.example.com/auth/oidc"))

    assert_equal custom, strategy.send(:redirect_uri)
  end

  def test_invalid_redirect_uri_raises_configuration_error
    ["", "  ", "/auth/oidc/callback", "app.example.com/auth/oidc/callback", "ftp://app.example.com/callback",
     "https://app.example.com/auth/oidc/callback#fragment", "https://app.example.com/a b"].each do |value|
      strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(redirect_uri: value))
      strategy.instance_variable_set(:@env, Rack::MockRequest.env_for("https://app.example.com/auth/oidc"))

      assert_raises(OmniauthOidc::ConfigurationError, "expected #{value.inspect} to be rejected") do
        strategy.send(:redirect_uri)
      end
    end
  end

  def test_http_redirect_uri_is_allowed
    custom = "http://localhost:3000/auth/oidc/callback"
    strategy = OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(redirect_uri: custom))

    assert_equal custom, strategy.send(:redirect_uri)
  end

  def test_redirect_uri_in_extra_authorize_params_logs_warning
    log = capture_log do
      OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(extra_authorize_params: { redirect_uri: "https://x" }))
    end

    assert_includes log, "redirect_uri in extra_authorize_params is ignored"
  end

  def test_extra_authorize_params_without_redirect_uri_logs_nothing
    log = capture_log do
      OmniAuth::Strategies::Oidc.new(app, strategy_options.merge(extra_authorize_params: { tenant: "common" }))
    end

    assert_empty log
  end
end
