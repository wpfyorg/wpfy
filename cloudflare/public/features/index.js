// Feature UI registry. Each feature owns one module exporting {id, title, render}.
import * as sitesCreate from './sites-create.js';
import * as sitesDelete from './sites-delete.js';
import * as domains from './domains.js';
import * as ssl from './ssl.js';
import * as php from './php.js';
import * as backups from './backups.js';
import * as files from './files.js';
import * as databases from './databases.js';
import * as cache from './cache.js';
import * as security from './security.js';
import * as observability from './observability.js';
import * as wordpress from './wordpress.js';
import * as provisioning from './provisioning.js';
import * as users from './users.js';

export const FEATURES = [sitesCreate, sitesDelete, domains, ssl, php, backups, files,
  databases, cache, security, observability, wordpress, provisioning, users];
