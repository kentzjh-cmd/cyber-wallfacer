"""Unit and CodeCollector integration tests for the Java Spring extractor (M8)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.code_java import (
    JavaSpringEndpointExtractor,
    extract_java_class_fields,
    extract_java_methods,
    extract_security_matcher_rules,
    extract_spring_routes,
)
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    SecurityNode,
)


def _make_sink(node_id: str, file_path: str, line: int) -> tuple[SecurityNode, str, int]:
    node = SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=node_id,
        attributes={"file": file_path, "line": line, "vuln_type": "SQLi"},
        project_id="test",
    )
    return (node, file_path, line)


class JavaSpringExtractorUnitTests(unittest.TestCase):
    def test_spring_controller_routes_params_and_auth_annotations(self) -> None:
        src = """\
package com.example.orders;

@RestController
@RequestMapping("/api/v1/orders")
public class OrderController {

    @GetMapping("/{id}")
    @PreAuthorize("hasRole('USER')")
    public Order getOrder(
        @PathVariable("id") Long orderId,
        @RequestParam(value = "expand", required = false) String expand,
        @RequestHeader("X-Tenant") String tenant
    ) {
        return null;
    }

    @PostMapping
    @Secured("ROLE_ADMIN")
    public Order createOrder(@RequestBody CreateOrderReq payload) {
        return null;
    }

    @RequestMapping(value = "/public/search", method = RequestMethod.GET)
    @PreAuthorize("permitAll()")
    public List<Order> search(@RequestParam String q) {
        return List.of();
    }
}
"""
        routes = extract_spring_routes(src, "orders/OrderController.java")
        by_key = {(r.method, r.path): r for r in routes}

        get_order = by_key[("GET", "/api/v1/orders/{id}")]
        self.assertEqual(get_order.framework, "spring_mvc")
        self.assertEqual(get_order.handler, "OrderController.getOrder")
        self.assertTrue(get_order.auth_required)
        self.assertEqual(get_order.auth_middlewares, ("@PreAuthorize",))
        self.assertEqual(get_order.path_params, ("id",))
        self.assertEqual(get_order.query_params, ("expand",))
        self.assertEqual(get_order.header_params, ("X-Tenant",))

        create_order = by_key[("POST", "/api/v1/orders")]
        self.assertTrue(create_order.auth_required)
        self.assertEqual(create_order.auth_middlewares, ("@Secured",))
        self.assertEqual(create_order.body_params, ("payload",))

        search = by_key[("GET", "/api/v1/orders/public/search")]
        self.assertFalse(search.auth_required)
        self.assertEqual(search.query_params, ("q",))

    def test_security_filter_chain_rules(self) -> None:
        sec_src = """\
package com.example.orders;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/public/**", "/health").permitAll()
            .requestMatchers("/api/admin/**").authenticated()
        );
        return http.build();
    }
}
"""
        ctrl_src = """\
package com.example.orders;

@RestController
public class AdminController {
    @GetMapping("/api/public/info")
    public String info() {
        return "ok";
    }

    @PostMapping("/api/admin/export")
    public String export() {
        return "csv";
    }
}
"""
        rules = extract_security_matcher_rules(sec_src, "orders/SecurityConfig.java")
        self.assertEqual(len(rules), 3)

        routes = extract_spring_routes(ctrl_src, "orders/AdminController.java", security_rules=rules)
        by_path = {r.path: r for r in routes}
        self.assertFalse(by_path["/api/public/info"].auth_required)
        self.assertTrue(by_path["/api/admin/export"].auth_required)
        self.assertIn("SecurityFilterChain:authenticated(/api/admin/**)", by_path["/api/admin/export"].auth_middlewares)

    def test_controller_to_injected_service_one_hop_calls(self) -> None:
        ctrl_src = """\
package com.example.orders;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private final OrderService orderService;

    @GetMapping("/search")
    public List<Order> search(@RequestParam("q") String q) {
        return orderService.findByQuery(q);
    }
}
"""
        svc_src = """\
package com.example.orders;

@Service
public class OrderServiceImpl {
    public List<Order> findByQuery(String q) {
        String sql = "SELECT * FROM orders WHERE name = '" + q + "'";
        return jdbcTemplate.query(sql);
    }
}
"""
        methods = extract_java_methods(svc_src, "orders/OrderServiceImpl.java")
        self.assertEqual([m.qualified_name for m in methods], ["OrderServiceImpl.findByQuery"])

        # Sink is at line 7 inside OrderServiceImpl.findByQuery
        sink_tuple = _make_sink("sink:java:sqli", "orders/OrderServiceImpl.java", 7)
        extractor = JavaSpringEndpointExtractor()
        nodes, edges = extractor.extract(
            {
                "orders/OrderController.java": ctrl_src,
                "orders/OrderServiceImpl.java": svc_src,
            },
            [sink_tuple],
            service="orders-java",
            project_id="proj-java",
        )

        ep_nodes = [n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT]
        self.assertEqual(len(ep_nodes), 1)
        ep = ep_nodes[0]
        self.assertEqual(ep.node_id, "ep:get:/api/orders/search")
        self.assertEqual(ep.attributes["query_params"], ["q"])

        calls = [e for e in edges if e.relation == RelationType.CALLS]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].source_id, "ep:get:/api/orders/search")
        self.assertEqual(calls[0].target_id, "sink:java:sqli")

    def test_code_collector_end_to_end_java_repo_with_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "spring-orders"
            repo.mkdir()
            (repo / "OrderController.java").write_text(
                """\
package com.example;

@RestController
@RequestMapping("/api/v1")
public class OrderController {
    private final OrderService orderService;

    @GetMapping("/orders/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public String getOrder(@PathVariable("id") String id) {
        return orderService.load(id);
    }
}
""",
                encoding="utf-8",
            )
            (repo / "OrderService.java").write_text(
                """\
package com.example;

@Service
public class OrderService {
    public String load(String id) {
        return jdbc.queryForObject("SELECT * FROM orders WHERE id = " + id, String.class);
    }
}
""",
                encoding="utf-8",
            )
            sarif_path = repo / "semgrep.sarif"
            sarif_path.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "semgrep"}},
                                "results": [
                                    {
                                        "ruleId": "java.spring.security.audit.sqli.jdbc-sqli",
                                        "message": {"text": "SQL injection in jdbc.queryForObject"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "spring-orders/OrderService.java"},
                                                    "region": {"startLine": 6},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            collector = CodeCollector()
            cfg = DataSourceConfig(
                source_id="code-java",
                layer=ControlLayer.CODE,
                provider="local_repo",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(repo),
                options={
                    "repo_paths": [str(repo)],
                    "sarif_paths": [str(sarif_path)],
                    "service": "spring-orders",
                },
            )
            nodes, edges = collector.collect(cfg, project_id="proj-java")
            ep_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
            self.assertIn("ep:get:/api/v1/orders/{id}", ep_ids)
            calls = [
                e for e in edges if e.relation == RelationType.CALLS and e.source_id == "ep:get:/api/v1/orders/{id}"
            ]
            self.assertEqual(len(calls), 1)
            auth_edges = [
                e
                for e in edges
                if e.relation == RelationType.GUARDED_BY_AUTH
                and e.source_id == "ep:get:/api/v1/orders/{id}"
            ]
            self.assertEqual(len(auth_edges), 1)

    def test_java_8_multihop_calls_and_permission_annotations(self) -> None:
        ctrl_src = """\
package com.ruoyi.web.controller.system;

@RestController
@RequestMapping("/system/notice")
public class SysNoticeController {
    @Autowired
    private ISysNoticeService noticeService;

    @PreAuthorize("@ss.hasPermi('system:notice:query')")
    @GetMapping("/{noticeId}")
    public AjaxResult getInfo(@PathVariable Long noticeId) {
        return AjaxResult.success(noticeService.selectNoticeById(noticeId));
    }
}
"""
        svc_src = """\
package com.ruoyi.system.service.impl;

@Service
public class SysNoticeServiceImpl implements ISysNoticeService {
    @Autowired
    private NoticeAuditHelper auditHelper;

    public SysNotice selectNoticeById(Long noticeId) {
        auditHelper.notifyWebhook(noticeId);
        return null;
    }
}
"""
        helper_src = """\
package com.ruoyi.system.service.impl;

@Component
public class NoticeAuditHelper {
    public void notifyWebhook(Long noticeId) {
        HttpUtils.sendGet("http://internal/audit?id=" + noticeId);
    }
}
"""
        util_src = """\
package com.ruoyi.common.utils.http;

public class HttpUtils {
    public static String sendGet(String url) {
        return new URL(url).openConnection().toString();
    }
}
"""
        # Sink sits 3 hops deep inside HttpUtils.sendGet (line 5)
        sink_tuple = _make_sink("sink:java:ssrf:http-utils", "ruoyi/HttpUtils.java", 5)
        extractor = JavaSpringEndpointExtractor()
        nodes, edges = extractor.extract(
            {
                "ruoyi/SysNoticeController.java": ctrl_src,
                "ruoyi/SysNoticeServiceImpl.java": svc_src,
                "ruoyi/NoticeAuditHelper.java": helper_src,
                "ruoyi/HttpUtils.java": util_src,
            },
            [sink_tuple],
            service="ruoyi-java",
            project_id="java-lab",
        )
        ep_nodes = [n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT]
        self.assertEqual(len(ep_nodes), 1)
        ep = ep_nodes[0]
        self.assertEqual(ep.node_id, "ep:get:/system/notice/{noticeId}")
        self.assertEqual(ep.attributes["auth_middlewares"], ["@PreAuthorize"])
        self.assertEqual(
            ep.attributes["permission_annotations"],
            ['@PreAuthorize("@ss.hasPermi(\'system:notice:query\')")'],
        )
        calls = [
            e
            for e in edges
            if e.relation == RelationType.CALLS
            and e.source_id == ep.node_id
            and e.target_id == "sink:java:ssrf:http-utils"
        ]
        self.assertEqual(len(calls), 1)


class JavaFieldExtractorPrecisionTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_ignores_local_variables_and_return_throw_keywords(self) -> None:
        source = """\
package com.example;

@RestController
public class OrderController {
    @Autowired
    private OrderService orderService;
    private final AuditHelper auditHelper;

    public OrderDto getOrder(String id) {
        OrderDto localDto = orderService.find(id);
        if (localDto == null) {
            throw notFoundException;
        }
        return localDto;
    }
}
"""
        fields = extract_java_class_fields(source)
        self.assertEqual(
            fields["OrderController"],
            {"orderService": "OrderService", "auditHelper": "AuditHelper"},
        )


class JavaHttpMethodAnyRequestTests(unittest.TestCase):
    """Per-HTTP-method authorization inherited from Spring Security matchers."""

    def test_any_request_auth_applies_per_http_method(self) -> None:
        sec_java = """
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers(HttpMethod.GET, "/api/items/**").permitAll()
            .anyRequest().authenticated()
        );
        """
        rules = extract_security_matcher_rules(sec_java, "SecurityConfig.java")
        ctrl_java = """
        @RestController
        @RequestMapping("/api/items")
        public class ItemController {
            @GetMapping("/{id}")
            public String getItem() { return "ok"; }

            @DeleteMapping("/{id}")
            public String deleteItem() { return "del"; }
        }
        """
        routes = extract_spring_routes(ctrl_java, "ItemController.java", security_rules=rules)
        by_method = {r.method: r for r in routes}
        self.assertFalse(by_method["GET"].auth_required)
        self.assertTrue(by_method["DELETE"].auth_required)

        # Repeated ** segments do not explode: the Ant pattern still fails to match a
        # path whose last segment differs, so the rule never marks the route.
        deep_rules = extract_security_matcher_rules(
            "http.authorizeHttpRequests(auth -> auth"
            '.requestMatchers("/**/**/**/**/**/**/tail").authenticated());',
            "SecurityConfig.java",
        )
        deep_ctrl_java = """
        @RestController
        public class DeepController {
            @GetMapping("/a/b/c/d/e/f/g/h/i/j/k")
            public String deep() { return "ok"; }
        }
        """
        deep_routes = extract_spring_routes(
            deep_ctrl_java, "DeepController.java", security_rules=deep_rules
        )
        self.assertEqual(len(deep_routes), 1)
        self.assertEqual(deep_routes[0].path, "/a/b/c/d/e/f/g/h/i/j/k")
        self.assertFalse(deep_routes[0].auth_required)


if __name__ == "__main__":
    unittest.main()
