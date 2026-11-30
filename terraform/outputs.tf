output "deployed_azure_runners" {
  description = "Public IPs, Azure regions, and assigned simulation tools of all temporary runners"
  value = {
    for k, vm in azurerm_linux_virtual_machine.runner_vm : k => {
      vm_name      = vm.name
      azure_region = vm.location
      public_ip    = azurerm_public_ip.runner_pip[k].ip_address
      tool         = var.runners[k].tool
      target       = "http://${var.honeypot_target_ip}:${var.honeypot_http_port}"
    }
  }
}
