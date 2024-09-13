const gulp = require('gulp');
const uglify = require('gulp-uglify');

const srcPacScriptFile='../service-workers/proxy.js'
const pacScriptFile='../build/service-workers'
const extMinifyDir='../minify-extension/**'
const srcManifestFile = '../manifest.json'
const manifestFile = '../build'
const srcResourcesFiles ='../resources/**/*.{css,html,png,jpg,gif,svg,webp}';
const resourcesFiles ='../build/resources/';



const jsFiles=['../**/*.js','../**/**/*.js',
    '!'+srcPacScriptFile,
    '!'+extMinifyDir
]


gulp.task('pack-js', function(){
    return gulp.src(jsFiles)
    .pipe(uglify())
    .pipe(gulp.dest('../build'));
})

gulp.task('add-pacscript', function() {
    return gulp.src(srcPacScriptFile)
    .pipe(gulp.dest(pacScriptFile));
})

gulp.task('add-manifest', function() {
    return gulp.src(srcManifestFile)
    .pipe(gulp.dest(manifestFile));
})

gulp.task('add-resources', function() {
    return gulp.src(srcResourcesFiles,{encoding: false})
    .pipe(gulp.dest(resourcesFiles));
})


gulp.task('default', gulp.series('pack-js','add-pacscript','add-manifest','add-resources'));