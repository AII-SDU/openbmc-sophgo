// Test-only transform: avoid the legacy project's mismatched preset-env and
// the upstream Vue renderer, neither of which is needed for native Node tests.
const resolve = (name) => require.resolve(name, { paths: [process.cwd()] });
const babel = require(resolve('@babel/core'));

module.exports = {
  process(source, filename) {
    return babel.transformSync(source, {
      filename,
      babelrc: false,
      configFile: false,
      plugins: [
        resolve('babel-plugin-jest-hoist'),
        resolve('@babel/plugin-transform-modules-commonjs'),
      ],
    });
  },
};
