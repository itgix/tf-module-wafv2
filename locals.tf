locals {
  aws_managed_waf_rule_groups_for_acl = var.aws_managed_waf_rule_groups

  # Optional scope-down on AWS managed rule groups: the group only inspects requests that are NOT in the
  # excluded IP set(s). Sources of excluded IP set ARNs per group (combined, de-duplicated):
  #   - scope_down_exclude_ip_set_key  -> key of an ip_prefix_sets entry (module-created sets, IPv4 and/or IPv6)
  #   - scope_down_exclude_ip_set_arns -> list of existing IP set ARNs
  #   - scope_down_statement.not_statement.statement.ip_set_reference_statement.arn (single ARN shorthand)
  # Keyed like the rule loop in webacl.tf.
  managed_group_scope_down_all = {
    for g in local.aws_managed_waf_rule_groups_for_acl : "${g.name}-${g.priority}" => {
      arns = distinct(concat(
        try(g.scope_down_exclude_ip_set_key, null) == null ? [] : compact([
          try(aws_wafv2_ip_set.prefix_ipv4[g.scope_down_exclude_ip_set_key].arn, null),
          try(aws_wafv2_ip_set.prefix_ipv6[g.scope_down_exclude_ip_set_key].arn, null),
        ]),
        try(g.scope_down_exclude_ip_set_arns, []),
        try([g.scope_down_statement.not_statement.statement.ip_set_reference_statement.arn], []),
      ))
      forwarded_ip_config = try(
        g.scope_down_forwarded_ip_config,
        g.scope_down_statement.not_statement.statement.ip_set_reference_statement.ip_set_forwarded_ip_config,
        null
      )
    }
  }

  managed_group_scope_down = {
    for k, v in local.managed_group_scope_down_all : k => v if length(v.arns) > 0
  }

  effective_custom_managed_waf_rule_groups_for_acl = [
    for r in var.custom_managed_waf_rule_groups : r
    if(
      (var.web_acl_scope == "CLOUDFRONT" && contains(r.rule_group_arn, ":global/")) ||
      (var.web_acl_scope == "REGIONAL" && contains(r.rule_group_arn, ":regional/"))
    )
  ]

  # Includes rate limits via statement.rate_based_statement (there is no separate rate_limit_rules input).
  custom_rules_for_acl = var.custom_rules

  ip_prefix_rule_is_v4_only = {
    for r in var.ip_prefix_rules : r.name => (
      length(var.ip_prefix_sets[r.ip_set_key].ipv4_prefixes) > 0 &&
      length(var.ip_prefix_sets[r.ip_set_key].ipv6_prefixes) == 0
    )
  }
  ip_prefix_rule_is_v6_only = {
    for r in var.ip_prefix_rules : r.name => (
      length(var.ip_prefix_sets[r.ip_set_key].ipv6_prefixes) > 0 &&
      length(var.ip_prefix_sets[r.ip_set_key].ipv4_prefixes) == 0
    )
  }
  ip_prefix_rule_is_both_families = {
    for r in var.ip_prefix_rules : r.name => (
      length(var.ip_prefix_sets[r.ip_set_key].ipv4_prefixes) > 0 &&
      length(var.ip_prefix_sets[r.ip_set_key].ipv6_prefixes) > 0
    )
  }
}
