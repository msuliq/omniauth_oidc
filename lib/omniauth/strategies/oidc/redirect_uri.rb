# frozen_string_literal: true

module OmniAuth
  module Strategies
    class Oidc
      # The callback URL sent to the provider. The request and callback phases both read it from here,
      # so the authorization request and the token exchange always send the same value (RFC 6749 4.1.3).
      module RedirectUri
        private

        def redirect_uri
          configured_redirect_uri || "#{request.base_url}/auth/#{name}/callback"
        end

        # The redirect_uri option, or nil when it is not set.
        # Raises ConfigurationError unless it is an absolute http(s) URL without a fragment (RFC 6749 3.1.2).
        def configured_redirect_uri
          value = options.redirect_uri
          return if value.nil?

          uri = parse_redirect_uri(value)
          return value if uri.is_a?(URI::HTTP) && !uri.host.to_s.empty? && uri.fragment.nil?

          raise OmniauthOidc::ConfigurationError,
                "redirect_uri must be an absolute http(s) URL without a fragment, got #{value.inspect}"
        end

        def parse_redirect_uri(value)
          URI.parse(value.to_s)
        rescue URI::InvalidURIError
          raise OmniauthOidc::ConfigurationError, "redirect_uri is not a valid URL: #{value.inspect}"
        end

        # OmniAuth only handles the provider's redirect on callback_path. A redirect_uri with any other path
        # reaches the host app unauthenticated, unless a proxy rewrites it.
        def warn_redirect_uri_path_mismatch
          value = configured_redirect_uri
          # A callable callback_path matches requests itself, so there is no single path to compare with
          return if value.nil? || options.callback_path.respond_to?(:call)

          path = URI.parse(value).path
          return if path.casecmp?(callback_path)

          OmniauthOidc::Logging.warn("The redirect_uri path #{path} does not match the callback path " \
                                     "#{callback_path} of the #{name} provider, so OmniAuth will not handle " \
                                     "the provider's redirect. Set callback_path to #{path}.")
        end

        # The README used to say redirect_uri could not be configured, so it may have been set here instead.
        def warn_redirect_uri_in_extra_authorize_params
          return unless options.extra_authorize_params.to_h.keys.any? { |key| key.to_s == "redirect_uri" }

          OmniauthOidc::Logging.warn("redirect_uri in extra_authorize_params is ignored by the #{name} provider. " \
                                     "Use the redirect_uri option instead.")
        end
      end
    end
  end
end
