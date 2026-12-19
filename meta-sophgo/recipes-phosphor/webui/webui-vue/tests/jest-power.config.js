// Run from the unpacked webui-vue source root. These API/store tests do not
// need the missing vue2-jest renderer in the legacy upstream test preset.
module.exports = {
  rootDir: process.cwd(),
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/tests'],
  testMatch: ['**/PowerAlarmConfig.spec.js'],
  transform: {
    '^.+\\.js$': require.resolve('./power-transform'),
  },
  moduleNameMapper: { '^@/(.*)$': '<rootDir>/src/$1' },
};
