const gulp = require('gulp');
const uglify = require('gulp-uglify');
const clean = require('gulp-clean');

const srcPacScriptFile='../service-workers/autoConfig.js'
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

//remove existing build-dir
gulp.task('remove-build', function() {
    return gulp.src('../build/', { read: false, allowEmpty: true })
        .pipe(clean({force: true}));
});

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

gulp.task('default', gulp.series('remove-build','pack-js','add-pacscript','add-manifest','add-resources'));