locals {
  aws_managed_waf_rule_groups_for_acl = var.aws_managed_waf_rule_groups

  # Optional scope-down on AWS managed rule groups: the group only inspects requests that are NOT in the
  # referenced ip_prefix_sets entry (scope_down_exclude_ip_set_key). Keyed like the rule loop in webacl.tf.
  managed_group_scope_down = {
    for g in local.aws_managed_waf_rule_groups_for_acl : "${g.name}-${g.priority}" => {
      ip_set_key          = g.scope_down_exclude_ip_set_key
      forwarded_ip_config = try(g.scope_down_forwarded_ip_config, null)
      has_v4              = length(var.ip_prefix_sets[g.scope_down_exclude_ip_set_key].ipv4_prefixes) > 0
      has_v6              = length(var.ip_prefix_sets[g.scope_down_exclude_ip_set_key].ipv6_prefixes) > 0
    }
    if try(g.scope_down_exclude_ip_set_key, null) != null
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
