<script setup lang="ts">
import type { DroneVariant } from '@/utils/waypointPresentation'
import { computed } from 'vue'
const props=withDefaults(defineProps<{headingDeg?:number;variant?:DroneVariant;size?:number;label:string}>(),{headingDeg:0,variant:'neutral',size:44})
const rotors=[[-18,-18],[18,-18],[-18,18],[18,18]]
// Keep the rotated drawing's enclosing box at the requested display size.
// This is glyph fitting only, never a simulation-position or heading change.
const fit=computed(()=>{const radians=props.headingDeg*Math.PI/180;return 1/(Math.abs(Math.cos(radians))+Math.abs(Math.sin(radians)))})
</script>
<template>
  <svg xmlns="http://www.w3.org/2000/svg" :width="size" :height="size" viewBox="-28 -28 56 56" class="drone-glyph" :class="variant" :data-variant="variant" :data-heading="headingDeg" role="img" :aria-label="label">
    <title>{{label}}</title>
    <g :transform="`rotate(${headingDeg}) scale(${fit})`" class="airframe">
      <path v-for="(p,i) in rotors" :key="`arm-${i}`" :d="`M ${p[0]!/4} ${p[1]!/4} L ${p[0]} ${p[1]}`" class="rotor-arm"/>
      <g v-for="(p,i) in rotors" :key="`rotor-${i}`" class="rotor" :transform="`translate(${p.join(' ')})`">
        <circle r="10" class="rotor-ring"/>
        <path d="M-7-2Q-3-6 0 0Q3 6 7 2M-2 7Q-6 3 0 0Q6-3 2-7" class="rotor-blade"/>
        <circle r="2.1" class="rotor-hub"/>
      </g>
      <!-- A tapered tail at -X and a raised cockpit/nose at +X are asymmetric. -->
      <path d="M-16-5L-8-9H6L18-4L21 0L18 4L6 9H-8L-16 5Z" class="fuselage"/>
      <path d="M4-5L13-3L16 0L13 3L4 5Z" class="cockpit"/>
      <path d="M-11-3H-5M-11 0H-5M-11 3H-5" class="tail-vents"/>
      <path d="M20-3L24 0L20 3" class="nose"/>
    </g>
  </svg>
</template>
<style scoped>
.drone-glyph{display:block;overflow:visible;--drone-color:#65758a;--drone-tint:#edf1f6;color:var(--drone-color)}
.sender{--drone-color:#16835d;--drone-tint:#dff5eb}.attacker{--drone-color:#c74535;--drone-tint:#ffebe5}.listener{--drone-color:#8153b4;--drone-tint:#f0e6ff}.receiver{--drone-color:#246fc4;--drone-tint:#e2efff}
.rotor-arm{fill:none;stroke:#35485d;stroke-width:5;stroke-linecap:round}.rotor-ring{fill:#fff;fill-opacity:.95;stroke:currentColor;stroke-width:2.4}.rotor-blade{fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;opacity:.7}.rotor-hub{fill:#35485d}.fuselage{fill:var(--drone-tint);stroke:currentColor;stroke-width:2.2;stroke-linejoin:round}.cockpit{fill:currentColor;stroke:white;stroke-width:1}.tail-vents{fill:none;stroke:#526478;stroke-width:1.5}.nose{fill:none;stroke:currentColor;stroke-width:2.4;stroke-linejoin:round}
</style>
