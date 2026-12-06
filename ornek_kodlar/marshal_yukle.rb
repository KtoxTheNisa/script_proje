require "base64"

def restore_cart_state(encoded_cookie)
  raw_bytes = Base64.decode64(encoded_cookie.to_s)
  Marshal.load(raw_bytes)
end
