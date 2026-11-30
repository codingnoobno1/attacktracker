output "tracked_azure_vms" {
  description = "Public IPs, regions, and live Python VM Tracker status URLs for all 5 Azure VMs"
  value = {
    for k, vm in azurerm_linux_virtual_machine.tracked_vm : k => {
      vm_name      = vm.name
      region_label = var.azure_vms[k].label
      azure_region = vm.location
      public_ip    = azurerm_public_ip.vm_pip[k].ip_address
      health_url   = "http://${azurerm_public_ip.vm_pip[k].ip_address}:${var.vm_tracker_port}/health"
      status_url   = "http://${azurerm_public_ip.vm_pip[k].ip_address}:${var.vm_tracker_port}/status"
    }
  }
}
