project('sg2042-snmp', 'cpp', version: '1.0',
        default_options: ['cpp_std=c++17', 'warning_level=2', 'werror=true'])
config = configuration_data()
config.set_quoted('SG2042_SNMP_OID_ROOT', get_option('oid_root'))
config.set_quoted('SG2042_SNMP_AGENTX_SOCKET', get_option('agentx_socket'))
configure_file(output: 'config.h', configuration: config)
executable('sg2042-snmp', 'agent.cpp', 'dbus.cpp', 'platform.cpp',
           dependencies: [dependency('netsnmp-agent'), dependency('libsystemd'), dependency('threads')],
           install: true, install_dir: get_option('sbindir'))
unit = executable('test-platform', 'test-platform.cpp', 'platform.cpp')
test('platform-mapping', unit)
mib = configuration_data()
mib.set('ROOT', ' '.join(get_option('oid_root').split('.')))
mib.set('ROOT_DOTTED', get_option('oid_root'))
configure_file(input: 'SG2042-BMC-MIB.txt.in', output: 'SG2042-BMC-MIB.txt',
               configuration: mib, install_dir: get_option('datadir') / 'snmp/mibs')
configure_file(input: 'sg2042-snmpd.conf.in', output: 'sg2042-snmpd.conf',
               configuration: mib, install_dir: get_option('datadir') / 'sg2042-snmp')
