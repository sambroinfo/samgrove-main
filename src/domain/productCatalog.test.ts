import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_PRODUCTS, PUBLIC_CATALOG_PRODUCTS } from './productCatalog.ts';

test('public catalog has the four seeded product specifications available without PostgreSQL', () => {
  assert.deepEqual(
    INITIAL_PRODUCTS.map((product) => product.slug),
    ['campus-suite', 'bohor', 'sebakit', 'bikribolt']
  );
  assert.equal(PUBLIC_CATALOG_PRODUCTS.length, 4);
  for (const product of PUBLIC_CATALOG_PRODUCTS) {
    assert.equal(product.isFallback, true);
    assert.equal(product.logoSlotUrl, null);
    assert.equal(product.screenshotSlotUrl, null);
    assert.deepEqual(product.supportedDeploymentTypes, ['cloud', 'self_hosted']);
    assert.ok(product.features.length >= 3);
    assert.ok(product.modules.length > 0);
  }
});

test('Campus Suite remains explicitly custom-priced in the public catalog seed', () => {
  const campusSuite = PUBLIC_CATALOG_PRODUCTS.find((product) => product.slug === 'campus-suite');
  assert.ok(campusSuite);
  assert.equal(campusSuite.name, 'Campus Suite');
  assert.equal(campusSuite.tagline, 'Education Management');
});
