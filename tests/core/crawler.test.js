import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TaskQueue } from '../../core/queue.js';
import {
  crawlPage,
  getSampleFieldValue,
  extractLinksAndFormsFromHtml,
  extractMenusFromHtml,
  parseSpaRoutesFromScript,
  extractAjaxFormsFromScript,
  synthesizeFormsFromOpenApi,
  runTargetCrawlPipeline
} from '../../core/crawler.js';

test('TaskQueue: deduplicates, filters static asset extensions, and locks to domain', () => {
  const q = new TaskQueue('https://example.com');
  
  q.push('https://example.com/page1');
  q.push('https://example.com/page1'); // duplicate
  q.push('https://other.com/ext');     // off-domain
  q.push('/relative');                // relative
  q.push('/build/assets/app.js');     // static JS asset (filtered)
  q.push('/build/assets/app.css');    // static CSS asset (filtered)
  q.push('/fonts/inter.woff2');       // static font asset (filtered)
  q.push('/images/logo.png');         // static image asset (filtered)
  
  assert.equal(q.totalFound, 3); // '/', '/page1', '/relative'
  assert.equal(q.pending.length, 3); // '/', '/page1', '/relative'
});

test('crawlPage: extracts links from HTML', async () => {
  const mockFetch = async () => ({
    status: 200,
    text: `
      <html>
        <a href="/about">About</a>
        <img src="img.png">
        <script src="/js/app.js"></script>
        <a href="https://external.com">External</a>
      </html>
    `
  });

  const links = await crawlPage('https://example.com', mockFetch);
  assert.ok(links.includes('/about'));
  assert.ok(links.includes('img.png'));
  assert.ok(links.includes('/js/app.js'));
  assert.ok(links.includes('https://external.com'));
});

test('crawlPage: preserves ?query params, decodes &amp;, strips #fragment, and handles empty/missing res.text', async () => {
  const mockFetch = async () => ({
    status: 200,
    text: `
      <html>
        <a href="/search?q=test&amp;page=2#results">Search</a>
        <a href="?page=2#top">Next</a>
        <a href="?page=2#bottom">Next Duplicate</a>
        <a href="https://example.com/items?id=42#sec">Item</a>
        <a href="javascript:alert(1)">JS</a>
      </html>
    `
  });

  const links = await crawlPage('https://example.com', mockFetch);
  assert.ok(links.includes('/search?q=test&page=2'));
  assert.ok(links.includes('?page=2'));
  assert.equal(links.filter(l => l === '?page=2').length, 1);
  assert.ok(links.includes('https://example.com/items?id=42'));
  assert.equal(links.some(l => l.includes('#')), false);
  assert.equal(links.some(l => l.startsWith('javascript:')), false);

  const emptyLinks = await crawlPage('https://example.com', async () => ({ status: 200 }));
  assert.deepEqual(emptyLinks, []);
});

test('crawlPage & extractMenusFromHtml: discovers Yii + AngularJS dropdown menus, submenus, $routeProvider templateUrls, and view forms', async () => {
  const baseUrl = 'https://satprocess.com/broadbandAdmin/index.php/default/index';
  const indexHtml = `
    <!DOCTYPE html>
    <html ng-app="adminApp">
    <head>
      <script src="/broadbandAdmin/assets/jquery/jquery-1.11.2.min.js"></script>
      <script src="/broadbandAdmin/assets/bootstrap/js/bootstrap.min.js"></script>
      <script src="/broadbandAdmin/assets/admin/js/angular.min.js"></script>
      <script src="/broadbandAdmin/assets/admin/js/app.js?t=1795656590"></script>
    </head>
    <body ng-controller="MenuController">
      <nav class="navbar navbar-default">
        <ul class="nav navbar-nav">
          <li>
            <a href="#" ng-click="selectPage('dashboard', $event)">Dashboard</a>
          </li>
          <li>
            <a href="#" class="dropdown-toggle" data-toggle="dropdown">Manage Tools</a>
            <ul class="dropdown-menu">
              <li><a href="#" ng-click="selectPage('configuration', $event)">Providers Configuration</a></li>
              <li><a href="#" ng-click="selectPage('zipcodemanager', $event)">Zip Code Manager</a></li>
              <li><a href="/access-manager">Access Manager</a></li>
              <!--<li><a href="#" ng-click="selectPage('access-manager', $event)">Access Manager 2</a></li>-->
              <li><a href="#" ng-click="selectPage('orderCreate', $event)">Manual BBND Order</a></li>
            </ul>
          </li>
          <li>
            <a href="#" class="dropdown-toggle" data-toggle="dropdown">Reports</a>
            <ul class="dropdown-menu">
              <li><a href="#" ng-click="selectPage('orders', $event)">Broadband Orders</a></li>
              <li><a href="#" ng-click="selectPage('slingtvreport', $event)">SlingTv Reports</a></li>
            </ul>
          </li>
          <li>
            <a href="#" class="dropdown-toggle" data-toggle="dropdown">External tools</a>
            <ul class="dropdown-menu">
              <li><a href="https://satprocess.com/mta/index.php/default/index" target="_blank">MTA Manager</a></li>
            </ul>
          </li>
          <li class="dropdown">
            <a href="#" class="dropdown-toggle" data-toggle="dropdown">Adrian Lara Perez</a>
            <ul class="dropdown-menu">
              <li><a href="/broadbandAdmin/index.php/site/logout">Logout</a></li>
            </ul>
          </li>
        </ul>
      </nav>
      <script>
        const environment = { baseUrl: '/broadbandAdmin/', environment: 'prod', isProd: true };
      </script>
    </body>
    </html>
  `;

  const appJs = `
    var adminApp = angular.module('adminApp', ['ngRoute']);
    var adminPath = environment.baseUrl;
    adminApp.config(['$routeProvider', function($routeProvider){
      $routeProvider.
        when('/dashboard', { templateUrl: adminPath + 'index.php/default/dashboard', controller: 'DashboardController' }).
        when('/configuration', { templateUrl: adminPath + 'index.php/configuration/index', controller: 'ConfigurationController' }).
        when('/zipcodemanager', { templateUrl: adminPath + 'index.php/zipcodemanager/index', controller: 'ZipCodeManagerController' }).
        when('/access-manager', { templateUrl: adminPath + 'index.php/skillgroupmanager/index', controller: 'SkillGroupManagerController' }).
        when('/orderCreate', { templateUrl: adminPath + 'index.php/OrderManage/orderCreate', controller: 'OrderCreateController' }).
        when('/orders', { templateUrl: adminPath + 'index.php/logreport/orders', controller: 'LogReportController' }).
        when('/slingtvreport', { templateUrl: adminPath + 'index.php/slingtvreport/index', controller: 'SlingTvReportController' }).
        when('/zipcodeupload', { templateUrl: adminPath + 'index.php/zipcodemanager/MassUpload', controller: 'ZipCodeManagerController' });
    }]);
  `;

  const orderCreateViewHtml = `
    <div class="panel">
      <h3>Create Manual Broadband Order</h3>
      <form id="manual-order-form" method="post" action="/broadbandAdmin/index.php/OrderManage/saveOrder">
        <input type="hidden" name="YII_CSRF_TOKEN" value="csrf123456" />
        <input type="text" ng-model="order.customerName" id="customer_name" />
        <select name="provider" ng-model="order.provider">
          <option value="att" selected>AT&amp;T</option>
          <option value="verizon">Verizon</option>
        </select>
        <textarea name="notes" ng-model="order.notes"></textarea>
        <button type="submit">Save Order</button>
      </form>
    </div>
  `;

  const mockFetch = async (url) => {
    if (url === baseUrl) {
      return { status: 200, url: baseUrl, text: indexHtml };
    }
    if (url.includes('/broadbandAdmin/assets/admin/js/app.js')) {
      return { status: 200, url, text: appJs };
    }
    if (url === 'https://satprocess.com/broadbandAdmin/index.php/OrderManage/orderCreate') {
      return { status: 200, url, text: orderCreateViewHtml };
    }
    return { status: 404, url, text: 'Not Found' };
  };

  const crawlRes = await crawlPage(baseUrl, mockFetch, { includeResponse: true });

  // 1. Verify menus & submenus extracted with resolved templateUrl and controller
  assert.ok(Array.isArray(crawlRes.menus));
  const configMenu = crawlRes.menus.find(m => m.parentMenu === 'Manage Tools' && m.label === 'Providers Configuration');
  assert.ok(configMenu, 'Expected Manage Tools -> Providers Configuration submenu');
  assert.equal(configMenu.kind, 'submenu');
  assert.equal(configMenu.controller, 'ConfigurationController');
  assert.equal(configMenu.url, 'https://satprocess.com/broadbandAdmin/index.php/configuration/index');

  const accessMenu = crawlRes.menus.find(m => m.parentMenu === 'Manage Tools' && m.label === 'Access Manager');
  assert.ok(accessMenu, 'Expected Manage Tools -> Access Manager submenu');
  assert.equal(accessMenu.url, 'https://satprocess.com/broadbandAdmin/index.php/skillgroupmanager/index');

  // Commented-out "Access Manager 2" must NOT be included
  assert.equal(crawlRes.menus.some(m => m.label === 'Access Manager 2'), false);

  // Unlinked $routeProvider route (/zipcodeupload) must be included under SPA Router ($routeProvider)
  const hiddenSpaRoute = crawlRes.menus.find(m => m.routeKey === 'zipcodeupload');
  assert.ok(hiddenSpaRoute, 'Expected unlinked $routeProvider route zipcodeupload');
  assert.equal(hiddenSpaRoute.kind, 'spa_route');
  assert.equal(hiddenSpaRoute.url, 'https://satprocess.com/broadbandAdmin/index.php/zipcodemanager/MassUpload');

  // External app link (/mta/) is classified as external_app in menus, and excluded from /broadbandAdmin/ crawl links
  const mtaMenu = crawlRes.menus.find(m => m.label === 'MTA Manager');
  assert.ok(mtaMenu);
  assert.equal(mtaMenu.kind, 'external_app');
  assert.equal(crawlRes.links.some(l => l.includes('/mta/')), false);

  // Logout link is classified as logout in menus and excluded from crawl links
  const logoutMenu = crawlRes.menus.find(m => m.label === 'Logout');
  assert.ok(logoutMenu);
  assert.equal(logoutMenu.kind, 'logout');
  assert.equal(crawlRes.links.some(l => l.includes('logout')), false);

  // 2. Verify crawling the discovered submenu view extracts its form, ng-model inputs, and YII_CSRF_TOKEN
  const orderViewCrawl = await crawlPage(
    'https://satprocess.com/broadbandAdmin/index.php/OrderManage/orderCreate',
    mockFetch,
    { includeResponse: true, discoverAppScripts: false }
  );
  assert.equal(orderViewCrawl.forms.length, 1);
  const orderForm = orderViewCrawl.forms[0];
  assert.equal(orderForm.formName, 'Create Manual Broadband Order');
  assert.equal(orderForm.method, 'POST');
  assert.equal(orderForm.csrfField, 'YII_CSRF_TOKEN');
  assert.deepEqual(
    orderForm.fields.map(f => f.name),
    ['customerName', 'provider', 'notes']
  );
});

test('extractAjaxFormsFromScript & synthesizeFormsFromOpenApi: extracts JS AJAX/JSON API forms and OpenAPI v3 operations while skipping destructive routes', () => {
  const pageUrl = 'https://satprocess.com/broadbandAdmin/index.php/default/index';
  const serviceJs = `
    var adminPath = '/broadbandAdmin/';
    adminApp.service('adminService', ['$http', function($http) {
      this.saveProviderConfig = function() {
        return $http.post(adminPath + 'index.php/configuration/save', {
          providerId: 'att',
          timeoutMs: 5000,
          active: true
        });
      };
      this.deleteZipCode = function(id) {
        return $http.post(adminPath + 'index.php/zipcodemanager/delete', { zipId: id });
      };
      this.searchOrders = function() {
        return axios.get('/broadbandAdmin/index.php/logreport/filter', {
          params: { status: 'pending', zip: '33101' }
        });
      };
    }]);
  `;

  const ajaxForms = extractAjaxFormsFromScript(serviceJs, pageUrl, '/broadbandAdmin/');
  assert.ok(Array.isArray(ajaxForms) && ajaxForms.length >= 2);

  const saveForm = ajaxForms.find(f => f.actionUrl.endsWith('/broadbandAdmin/index.php/configuration/save'));
  assert.ok(saveForm, 'Expected $http.post configuration/save endpoint to be synthesized');
  assert.equal(saveForm.method, 'POST');
  assert.equal(saveForm.contentType, 'json');
  assert.equal(saveForm.formType, 'ajax_endpoint');
  assert.deepEqual(saveForm.fields.map(f => f.name), ['providerId', 'timeoutMs', 'active']);

  // Destructive endpoint (/zipcodemanager/delete) must be excluded
  assert.equal(
    ajaxForms.some(f => f.actionUrl.includes('delete')),
    false,
    'Destructive delete endpoint must be skipped'
  );

  // OpenAPI v3 specification synthesis
  const openApiSpec = {
    openapi: '3.0.3',
    paths: {
      '/api/v1/orders': {
        post: {
          operationId: 'createBroadbandOrder',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    customerName: { type: 'string' },
                    zipCode: { type: 'string' },
                    speedTier: { type: 'integer' }
                  }
                }
              }
            }
          }
        },
        delete: {
          operationId: 'deleteAllOrders'
        }
      },
      '/api/v1/orders/purge': {
        post: {
          operationId: 'purgeOrders',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: { confirm: { type: 'boolean' } }
                }
              }
            }
          }
        }
      }
    }
  };

  const openApiForms = synthesizeFormsFromOpenApi(openApiSpec, 'https://satprocess.com/broadbandAdmin/');
  assert.equal(openApiForms.length, 1);
  assert.equal(openApiForms[0].actionUrl, 'https://satprocess.com/api/v1/orders');
  assert.equal(openApiForms[0].method, 'POST');
  assert.equal(openApiForms[0].contentType, 'json');
  assert.equal(openApiForms[0].formType, 'openapi_operation');
  assert.deepEqual(
    openApiForms[0].fields.map(f => f.name),
    ['customerName', 'zipCode', 'speedTier']
  );
});

test('crawlPage & parseSpaRoutesFromScript: discovers Laravel Wayfinder + Inertia.js post-login routes (/how-we-trade, /zero-dte/live, /zero-dte/closed, /positions, /settings/profile) and AppSidebar submenus', async () => {
  const dashboardUrl = 'https://fearlessbull.com/dashboard';
  const dashboardHtml = `
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <link rel="modulepreload" as="script" href="https://fearlessbull.com/build/assets/wayfinder-DsECxCHm.js" />
        <script type="module" src="https://fearlessbull.com/build/assets/app-Dhbkp27W.js"></script>
        <script type="module" src="https://fearlessbull.com/build/assets/Dashboard-Ctc30dMp.js"></script>
      </head>
      <body>
        <script data-page="app" type="application/json">{"component":"Dashboard","props":{},"url":"/dashboard"}</script>
        <div id="app"></div>
      </body>
    </html>
  `;

  const wayfinderAndSidebarJs = `
    var G=e=>({url:G.url(e),method:\`get\`});G.definition={methods:[\`get\`,\`head\`],url:\`/dashboard\`};
    var kc=e=>({url:kc.url(e),method:\`get\`});kc.definition={methods:[\`get\`,\`head\`],url:\`/vce-analysis\`};
    var K=e=>({url:K.url(e),method:\`get\`});K.definition={methods:[\`get\`,\`head\`,\`post\`],url:\`/positions\`};
    var Mc=e=>({url:Mc.url(e),method:\`get\`});Mc.definition={methods:[\`get\`,\`head\`],url:\`/how-we-trade\`};
    var q=e=>({url:q.url(e),method:\`get\`});q.definition={methods:[\`get\`,\`head\`],url:\`/settings/profile\`};
    var cc=e=>({url:cc.url(e),method:\`post\`});cc.definition={methods:[\`post\`],url:\`/logout\`};
    var J=e=>({url:J.url(e),method:\`get\`});J.definition={methods:[\`get\`,\`head\`],url:\`/zero-dte/live\`};
    var Y=e=>({url:Y.url(e),method:\`get\`});Y.definition={methods:[\`get\`,\`head\`],url:\`/zero-dte/closed\`};
    var Wc=r({__name:\`AppSidebar\`,setup(e){
      let n=P(()=>[
        {title:\`Dashboard\`,href:G(),icon:yo},
        {title:\`Zero DTE\`,href:J(),icon:ho,items:[{title:\`Live\`,href:J()},{title:\`Closed\`,href:Y()}]},
        {title:\`VCE Analysis\`,href:kc(),icon:fo}
      ]);
      let r=[{title:\`Repository\`,href:\`https://github.com/fearless-bull\`,icon:vo},{title:\`Documentation\`,href:Mc(),icon:mo}];
    }});
  `;

  const mockFetch = async (url) => {
    if (url === dashboardUrl) {
      return { status: 200, url: dashboardUrl, text: dashboardHtml };
    }
    if (url === 'https://fearlessbull.com/build/assets/app-Dhbkp27W.js') {
      return { status: 200, url, text: wayfinderAndSidebarJs };
    }
    return { status: 200, url, text: '' };
  };

  const crawlRes = await crawlPage(dashboardUrl, mockFetch, { includeResponse: true });

  // Verify all post-login Wayfinder routes are discovered as crawlable links
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/how-we-trade'), 'Expected /how-we-trade to be discovered');
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/zero-dte/live'), 'Expected /zero-dte/live to be discovered');
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/zero-dte/closed'), 'Expected /zero-dte/closed to be discovered');
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/vce-analysis'), 'Expected /vce-analysis to be discovered');
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/positions'), 'Expected /positions to be discovered');
  assert.ok(crawlRes.links.includes('https://fearlessbull.com/settings/profile'), 'Expected /settings/profile to be discovered');
  assert.equal(crawlRes.links.some(l => l.includes('/logout')), false, 'Logout route must not be enqueued');

  // Verify AppSidebar menus and Zero DTE -> Live / Closed submenus are extracted
  assert.ok(crawlRes.menus.some(m => m.parentMenu === 'Zero DTE' && m.label === 'Live' && m.kind === 'submenu' && m.url === 'https://fearlessbull.com/zero-dte/live'));
  assert.ok(crawlRes.menus.some(m => m.parentMenu === 'Zero DTE' && m.label === 'Closed' && m.kind === 'submenu' && m.url === 'https://fearlessbull.com/zero-dte/closed'));
  assert.ok(crawlRes.menus.some(m => m.label === 'Documentation' && m.url === 'https://fearlessbull.com/how-we-trade'));
  assert.ok(crawlRes.menus.some(m => m.label === 'Repository' && m.kind === 'external_app'));
  assert.ok(crawlRes.menus.some(m => m.kind === 'logout' && m.url === 'https://fearlessbull.com/logout'));
});

test('FINDING-2: pre-filled password and sensitive fields are never synthesized into links, discoveredUrls, or outbound GET probes', async () => {
  assert.equal(getSampleFieldValue({ name: 'password', type: 'password', value: 'SecretPw999!' }), 'test');
  assert.equal(getSampleFieldValue({ name: 'api_key', type: 'text', value: 'sk_live_secret_123' }), 'test');
  assert.equal(getSampleFieldValue({ name: 'sessionid', type: 'text', value: 'sess_abc_999' }), 'test');
  assert.equal(getSampleFieldValue({ name: 'LoginForm[password]', type: 'text', value: 'BracketSecret!' }), 'test');
  assert.equal(getSampleFieldValue({ name: 'q', type: 'text', value: 'searchTerm' }), 'searchTerm');

  const html = `
    <html>
      <body>
        <form method="post" action="/auth/login">
          <input type="text" name="username" value="alice" />
          <input type="password" name="password" value="Hunter2SecretPass!" />
          <input type="text" name="api_key" value="sk_live_secret_98765" />
          <button type="submit">Login</button>
        </form>
        <form method="get" action="/search">
          <input type="text" name="q" value="widgets" />
          <input type="password" name="secret_pin" value="9999" />
          <input type="text" name="access_token" value="TokSecretInGetForm" />
        </form>
        <input type="password" ng-model="cfg.password" value="StandalonePwSecret!" />
      </body>
    </html>
  `;

  const extracted = extractLinksAndFormsFromHtml(html, 'https://example.com/portal');
  const joinedLinks = extracted.links.join('\n');
  for (const forbidden of [
    'Hunter2SecretPass!',
    'sk_live_secret_98765',
    '9999',
    'TokSecretInGetForm',
    'StandalonePwSecret!',
    'password=',
    'api_key=',
    'secret_pin=',
    'access_token='
  ]) {
    assert.equal(joinedLinks.includes(forbidden), false, `extracted.links must not contain "${forbidden}"`);
  }
  assert.ok(extracted.links.includes('https://example.com/auth/login'));
  assert.ok(extracted.links.includes('https://example.com/search?q=widgets'));

  const outboundGetUrls = [];
  const mockFetch = async (url) => {
    outboundGetUrls.push(String(url));
    if (String(url).startsWith('https://example.com/portal')) {
      return { status: 200, url: 'https://example.com/portal', headers: { 'content-type': 'text/html' }, text: html };
    }
    return { status: 200, url: String(url), headers: { 'content-type': 'text/html' }, text: '<html><body>ok</body></html>' };
  };

  const pipelineRes = await runTargetCrawlPipeline('https://example.com/portal', mockFetch, { maxDepth: 2 });
  const serializedUrls = [...pipelineRes.discoveredUrls, ...outboundGetUrls].join('\n');
  for (const forbidden of [
    'Hunter2SecretPass!',
    'sk_live_secret_98765',
    '9999',
    'TokSecretInGetForm',
    'StandalonePwSecret!',
    'password=',
    'api_key=',
    'secret_pin=',
    'access_token='
  ]) {
    assert.equal(serializedUrls.includes(forbidden), false, `discoveredUrls/outbound GETs must not contain "${forbidden}"`);
  }
});

test('FINDING-3: rawLinks, menus, SPA JS menus, discoveredMenus, and discoveredForms strip sensitive query params and redact secret field values', async () => {
  const pageUrlWithSecret = 'https://example.com/app?session=PageSessionSecret111';
  const html = `
    <html>
      <body>
        <nav>
          <ul>
            <li><a href="/admin?access_token=MenuAccessToken333&view=users">Admin</a></li>
            <li><a href="#" ng-click="selectPage('/panel?session=ClickSession444&tab=main', $event)">Panel</a></li>
          </ul>
        </nav>
        <a href="/callback?access_token=UrlAccessToken222&tab=overview">Callback</a>
        <a href="https://example.com/oauth?token=AbsTokenSecret000">OAuth</a>
        <form method="post" action="/settings?session=FormActionSession666&section=api">
          <input type="hidden" name="YII_CSRF_TOKEN" value="csrf_keep_me" />
          <input type="hidden" name="api_key" value="HiddenApiSecret777" />
          <input type="password" name="password" value="FormPassword888" />
          <input type="text" name="access_token" value="FormAccessToken999" />
          <input type="text" name="displayName" value="Alice" />
        </form>
        <script>
          const sidebarNav = [
            { title: 'Billing', href: '/billing?token=JsMenuToken555&plan=pro' }
          ];
        </script>
      </body>
    </html>
  `;

  // 1. crawlPage({ includeResponse: false }) returns sanitized rawLinks (preserving relative paths)
  const mockFetch = async (url) => {
    if (String(url).startsWith('https://example.com/app')) {
      return { status: 200, url: pageUrlWithSecret, headers: { 'content-type': 'text/html' }, text: html };
    }
    return { status: 200, url: String(url), headers: { 'content-type': 'text/html' }, text: '<html></html>' };
  };
  const rawLinks = await crawlPage(pageUrlWithSecret, mockFetch, { includeResponse: false });
  assert.ok(rawLinks.includes('/callback?tab=overview'));
  assert.ok(rawLinks.includes('/admin?view=users'));
  assert.ok(rawLinks.includes('https://example.com/oauth'));
  for (const secret of ['UrlAccessToken222', 'MenuAccessToken333', 'AbsTokenSecret000', 'FormActionSession666']) {
    assert.equal(rawLinks.join('\n').includes(secret), false, `rawLinks must not leak "${secret}"`);
  }

  // 2. extractMenusFromHtml sanitizes url, trigger, and pageUrl
  const menus = extractMenusFromHtml(html, pageUrlWithSecret);
  assert.ok(menus.length >= 2);
  assert.equal(menus[0].url, 'https://example.com/admin?view=users');
  assert.equal(menus[0].trigger, 'href: /admin?view=users');
  assert.equal(menus[0].pageUrl, 'https://example.com/app');
  const menusJson = JSON.stringify(menus);
  for (const secret of ['MenuAccessToken333', 'ClickSession444', 'PageSessionSecret111']) {
    assert.equal(menusJson.includes(secret), false, `menus must not leak "${secret}"`);
  }

  // 3. parseSpaRoutesFromScript sanitizes jsMenus url, trigger, and pageUrl
  const spaParsed = parseSpaRoutesFromScript(
    `const nav = [{ title: 'Billing', href: '/billing?token=JsMenuToken555&plan=pro' }];`,
    pageUrlWithSecret
  );
  assert.equal(spaParsed.menus.length, 1);
  assert.equal(spaParsed.menus[0].url, 'https://example.com/billing?plan=pro');
  assert.equal(spaParsed.menus[0].trigger, 'href: /billing?plan=pro');
  assert.equal(spaParsed.menus[0].pageUrl, 'https://example.com/app');
  assert.equal(JSON.stringify(spaParsed).includes('JsMenuToken555'), false);
  assert.equal(JSON.stringify(spaParsed).includes('PageSessionSecret111'), false);

  // 4. runTargetCrawlPipeline sanitizes discoveredMenus and discoveredForms (redacting secrets while preserving CSRF token)
  const pipelineRes = await runTargetCrawlPipeline(pageUrlWithSecret, mockFetch, { maxDepth: 1 });
  const pipelineMenusJson = JSON.stringify(pipelineRes.discoveredMenus);
  for (const secret of ['PageSessionSecret111', 'MenuAccessToken333', 'ClickSession444', 'JsMenuToken555']) {
    assert.equal(pipelineMenusJson.includes(secret), false, `discoveredMenus must not leak "${secret}"`);
  }
  assert.ok(pipelineRes.discoveredMenus.length >= 2);
  assert.equal(pipelineRes.discoveredMenus[0].target, 'https://example.com/app');

  assert.equal(pipelineRes.discoveredForms.length, 1);
  const form = pipelineRes.discoveredForms[0];
  assert.equal(form.target, 'https://example.com/app');
  assert.equal(form.actionUrl, 'https://example.com/settings?section=api');
  assert.equal(form.pageUrl, 'https://example.com/app');
  assert.equal(form.csrfField, 'YII_CSRF_TOKEN');
  assert.equal(form.hiddenFields.YII_CSRF_TOKEN, 'csrf_keep_me');
  assert.equal(form.hiddenFields.api_key, '[REDACTED]');
  assert.equal(form.fields.find(f => f.name === 'password')?.value, '[REDACTED]');
  assert.equal(form.fields.find(f => f.name === 'access_token')?.value, '[REDACTED]');
  assert.equal(form.fields.find(f => f.name === 'displayName')?.value, 'Alice');

  const pipelineFormsJson = JSON.stringify(pipelineRes.discoveredForms);
  for (const secret of [
    'PageSessionSecret111',
    'FormActionSession666',
    'HiddenApiSecret777',
    'FormPassword888',
    'FormAccessToken999'
  ]) {
    assert.equal(pipelineFormsJson.includes(secret), false, `discoveredForms must not leak "${secret}"`);
  }
});
