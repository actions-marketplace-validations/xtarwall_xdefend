# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "minitest/autorun"
require "json"
require "xdefend"

REPO = File.expand_path("../..", __dir__)

def load_json(path)
  JSON.parse(File.read(path, mode: "r:UTF-8"), max_nesting: false)
end
