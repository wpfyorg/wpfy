// Static registry of feature contract modules. Each feature owns one file.
import * as sitesCreate from './sites-create.mjs';
import * as sitesDelete from './sites-delete.mjs';
import * as domains from './domains.mjs';
import * as ssl from './ssl.mjs';
import * as php from './php.mjs';
import * as backups from './backups.mjs';
import * as files from './files.mjs';
import * as databases from './databases.mjs';
import * as cache from './cache.mjs';
import * as security from './security.mjs';
import * as observability from './observability.mjs';
import * as wordpress from './wordpress.mjs';
import * as provisioning from './provisioning.mjs';
import * as users from './users.mjs';

const MODULES = [sitesCreate, sitesDelete, domains, ssl, php, backups, files, databases,
  cache, security, observability, wordpress, provisioning, users];

export const OPERATIONS = {};
for (const module of MODULES) {
  for (const [name, spec] of Object.entries(module.OPERATIONS ?? {})) {
    if (Object.hasOwn(OPERATIONS, name)) throw new Error(`duplicate operation ${name}`);
    OPERATIONS[name] = spec;
  }
}
export const usersFeature = users;
