"""Check CLI defaults and the values passed to runtime configuration."""

import sys

import fteproxy.cli
import fteproxy.conf


def test_config_defaults_and_overrides(monkeypatch):
    config = fteproxy.conf.conf.copy()
    monkeypatch.setattr(fteproxy.conf, 'conf', config)
    config['runtime.client.port'] = 9001
    monkeypatch.setattr(sys, 'argv', ['fteproxy'])
    defaults = fteproxy.cli.get_args()
    assert defaults.client_port == 9001
    assert defaults.quiet is False

    monkeypatch.setattr(sys, 'argv', [
        'fteproxy', '--client_port', '9010', '--server_ip', 'localhost',
        '--proxy_port', '9020', '--upstream-format', 'example', '--quiet',
    ])
    args = fteproxy.cli.get_args()
    assert args.client_port == '9010'
    assert args.quiet is True
    assert config['runtime.client.port'] == 9010
    assert config['runtime.server.ip'] == 'localhost'
    assert config['runtime.proxy.port'] == 9020
    assert config['runtime.state.upstream_language'] == 'example'
    assert config['runtime.loglevel'] == 0
